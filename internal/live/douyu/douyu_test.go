package douyu

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func buildRealisticObfuscatedEncJS(ver, salt string) string {
	return fmt.Sprintf(`
var vdwdae325w_64we = ["2","8","c","a","4","f","1","9","0","e","7","b","3","d","5","6"];
(function(){
	var _k = [0x12345678, 0x9abcdef0, 0x0fedcba9, 0x87654321];
	this.__dy_perm = function(hex32) {
		var w = [];
		for (var i = 0; i < 4; i++) {
			w[i] = (parseInt(hex32.substr(i * 8, 8), 16) ^ _k[i]) >>> 0;
		}
		var mixed = [
			((w[2] << 5) | (w[2] >>> 27)) >>> 0,
			(w[0] ^ w[3]) >>> 0,
			((w[1] << 11) | (w[1] >>> 21)) >>> 0,
			(w[3] + (w[0] & 0xffff)) >>> 0
		];
		var out = "";
		for (var j = 0; j < 4; j++) {
			var s = mixed[j].toString(16);
			while (s.length < 8) { s = "0" + s; }
			out += s;
		}
		return out;
	};
})();
function ub98484234(p1, p2, p3) {
	p1 = String(p1);
	p2 = String(p2);
	var v = %q;
	var rb = CryptoJS.MD5(p1 + p2 + p3 + v).toString();
	var step = __dy_perm(rb);
	var sign = CryptoJS.MD5(step + %q + vdwdae325w_64we.join("")).toString();
	return "v=" + v + "&did=" + p2 + "&tt=" + p3 + "&sign=" + sign;
}
`, ver, salt)
}

func expectedObfuscatedSign(rid, did string, ts int64, ver, salt string) string {
	h1 := md5.Sum([]byte(fmt.Sprintf("%s%s%d%s", rid, did, ts, ver)))
	rb := hex.EncodeToString(h1[:])

	keys := [4]uint32{0x12345678, 0x9abcdef0, 0x0fedcba9, 0x87654321}
	var w [4]uint32
	for i := 0; i < 4; i++ {
		rawBytes, _ := hex.DecodeString(rb[i*8 : (i+1)*8])
		w[i] = binary.BigEndian.Uint32(rawBytes) ^ keys[i]
	}
	mixed := [4]uint32{
		(w[2] << 5) | (w[2] >> 27),
		w[0] ^ w[3],
		(w[1] << 11) | (w[1] >> 21),
		w[3] + (w[0] & 0xffff),
	}
	step := fmt.Sprintf("%08x%08x%08x%08x", mixed[0], mixed[1], mixed[2], mixed[3])
	h2 := md5.Sum([]byte(step + salt + "28ca4f190e7b3d56"))
	return hex.EncodeToString(h2[:])
}

func TestSignObfuscatedCacheTTLAndLRU(t *testing.T) {
	var encHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/swf_api/homeH5Enc" {
			http.NotFound(w, r)
			return
		}
		encHits.Add(1)
		rid := r.URL.Query().Get("rids")
		js := buildRealisticObfuscatedEncJS("250120261208", "salt_"+rid)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": 0,
			"data": map[string]string{
				"room" + rid: js,
			},
		})
	}))
	defer srv.Close()

	var mu sync.Mutex
	curNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cookieStr := "acf_did=fallback_did; dy_did=custom_dy_did_99"

	client := NewClient(srv.Client(), func() string { return cookieStr })
	client.WebBaseURL = srv.URL
	client.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	ctx := context.Background()
	const ts int64 = 1765195200

	got, err := client.Sign(ctx, "288016", "", ts)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	wantSign := expectedObfuscatedSign("288016", "custom_dy_did_99", ts, "250120261208", "salt_288016")
	wantQuery := fmt.Sprintf("v=250120261208&did=custom_dy_did_99&tt=%d&sign=%s", ts, wantSign)
	if got != wantQuery {
		t.Fatalf("Sign mismatch:\n got: %s\nwant: %s", got, wantQuery)
	}
	if hits := encHits.Load(); hits != 1 {
		t.Fatalf("expected 1 homeH5Enc fetch, got %d", hits)
	}

	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			callTS := ts + int64(idx)
			did := fmt.Sprintf("did_%d", idx)
			q, serr := client.Sign(ctx, "288016", did, callTS)
			if serr != nil {
				t.Errorf("concurrent Sign(%d) failed: %v", idx, serr)
				return
			}
			exp := fmt.Sprintf("v=250120261208&did=%s&tt=%d&sign=%s",
				did, callTS, expectedObfuscatedSign("288016", did, callTS, "250120261208", "salt_288016"))
			if q != exp {
				t.Errorf("concurrent Sign(%d) = %q, want %q", idx, q, exp)
			}
		}(g)
	}
	wg.Wait()
	if hits := encHits.Load(); hits != 1 {
		t.Fatalf("expected cached program to serve all concurrent calls (1 fetch), got %d", hits)
	}

	cookieStr = "acf_did=only_acf_did"
	qAcf, err := client.Sign(ctx, "288016", "", ts)
	if err != nil || !strings.Contains(qAcf, "did=only_acf_did&") {
		t.Fatalf("expected acf_did in query, got %q (err=%v)", qAcf, err)
	}
	cookieStr = ""
	qDef, err := client.Sign(ctx, "288016", "", ts)
	if err != nil || !strings.Contains(qDef, "did="+DefaultDID+"&") {
		t.Fatalf("expected DefaultDID in query, got %q (err=%v)", qDef, err)
	}

	mu.Lock()
	curNow = curNow.Add(20*time.Minute + time.Second)
	mu.Unlock()
	if _, err := client.Sign(ctx, "288016", DefaultDID, ts); err != nil {
		t.Fatalf("Sign after TTL expiry failed: %v", err)
	}
	if hits := encHits.Load(); hits != 2 {
		t.Fatalf("expected re-fetch after 20m TTL (2 total), got %d", hits)
	}

	for i := 1; i <= 31; i++ {
		rid := fmt.Sprintf("100%02d", i)
		if _, err := client.Sign(ctx, rid, DefaultDID, ts); err != nil {
			t.Fatalf("Sign(%s) failed: %v", rid, err)
		}
	}
	beforeTouch := encHits.Load()
	if _, err := client.Sign(ctx, "288016", DefaultDID, ts); err != nil {
		t.Fatalf("MRU touch Sign(288016) failed: %v", err)
	}
	if encHits.Load() != beforeTouch {
		t.Fatalf("expected 288016 to still be in 32-entry cache before 33rd insert")
	}
	if _, err := client.Sign(ctx, "999999", DefaultDID, ts); err != nil {
		t.Fatalf("Sign(999999) failed: %v", err)
	}
	hitsAfter33 := encHits.Load()
	if _, err := client.Sign(ctx, "288016", DefaultDID, ts); err != nil {
		t.Fatalf("Sign(288016) after 33rd insert failed: %v", err)
	}
	if encHits.Load() != hitsAfter33 {
		t.Fatalf("expected MRU 288016 to survive eviction")
	}
	if _, err := client.Sign(ctx, "10001", DefaultDID, ts); err != nil {
		t.Fatalf("Sign(10001) after eviction failed: %v", err)
	}
	if encHits.Load() != hitsAfter33+1 {
		t.Fatalf("expected evicted LRU 10001 to re-fetch homeH5Enc")
	}
}

func TestSignTimeoutInterrupt(t *testing.T) {
	prog, err := compileSignProgram("666", `function ub98484234(a, b, c) { while (true) {} }`)
	if err != nil {
		t.Fatalf("compileSignProgram: %v", err)
	}
	start := time.Now()
	_, err = evalSignProgram(context.Background(), prog, "666", DefaultDID, 1700000000)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected infinite loop in ub98484234 to be interrupted")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected 500ms vm.Interrupt to abort promptly, took %v", elapsed)
	}
}

func TestResolveRealRIDVanityShortURLAndCheckStatus(t *testing.T) {
	var mobileHits atomic.Int32
	var srvURL string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/betard/728":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html>vanity shell</html>`))
		case "/728":
			mobileHits.Add(1)
			if !strings.Contains(r.Header.Get("User-Agent"), "iPhone") {
				t.Errorf("expected MOBILE_UA on m.douyu.com, got %q", r.Header.Get("User-Agent"))
			}
			_, _ = w.Write([]byte(`<!doctype html><script>window.$DATA = {"rid": 12821};</script>`))
		case "/betard/12821":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"room": map[string]any{
					"room_id":     12821,
					"room_name":   "今晚冲国服第一",
					"nickname":    "东北大鹌鹑",
					"show_status": 1,
					"videoLoop":   0,
					"room_pic":    "https://img.douyucdn.cn/cover12821.jpg",
					"avatar":      map[string]string{"big": "https://img.douyucdn.cn/av12821.jpg"},
				},
				"game": map[string]string{
					"tag_name": "英雄联盟",
				},
			})
		case "/betard/288016":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"room": map[string]any{
					"room_id":         288016,
					"room_name":       "LPL春季赛重播",
					"nickname":        "英雄联盟赛事",
					"show_status":     1,
					"videoLoop":       1,
					"second_lvl_name": "LOL赛事",
					"owner_avatar":    "https://img.douyucdn.cn/lpl.jpg",
				},
			})
		case "/betard/55555":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"room": map[string]any{
					"room_id":     55555,
					"room_name":   "明天见",
					"nickname":    "某主播",
					"show_status": 2,
					"videoLoop":   0,
					"cate_name":   "主机游戏",
				},
			})
		case "/s/shareVanity":
			http.Redirect(w, r, srvURL+"/jump/step2", http.StatusFound)
		case "/jump/step2":
			http.Redirect(w, r, "https://www.douyu.com/728", http.StatusFound)
		case "/s/shareTopic":
			http.Redirect(w, r, srvURL+"/topic/s15finals", http.StatusMovedPermanently)
		case "/topic/s15finals":
			_, _ = w.Write([]byte(`<html><script>var $ROOM = {}; $ROOM.room_id = 288016;</script></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	parsedSrv, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	baseRT := srv.Client().Transport
	if baseRT == nil {
		baseRT = http.DefaultTransport
	}
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Host == parsedSrv.Host {
				return baseRT.RoundTrip(req)
			}
			host := strings.ToLower(req.URL.Hostname())
			if host == "douyu.com" || strings.HasSuffix(host, ".douyu.com") {
				cloned := req.Clone(req.Context())
				cloned.URL.Scheme = parsedSrv.Scheme
				cloned.URL.Host = parsedSrv.Host
				cloned.Host = req.URL.Host
				return baseRT.RoundTrip(cloned)
			}
			return nil, fmt.Errorf("unexpected external dial in unit test: %s", req.URL.String())
		}),
	}

	client := NewClient(httpClient, nil)
	client.WebBaseURL = srv.URL
	client.MobileBaseURL = srv.URL

	ctx := context.Background()

	stLive, err := client.CheckStatus(ctx, "728")
	if err != nil {
		t.Fatalf("CheckStatus(728) failed: %v", err)
	}
	if stLive.RoomID != "728" || stLive.RealRoomID != "12821" || stLive.State != "live" {
		t.Fatalf("unexpected live status: %+v", stLive)
	}
	if stLive.Title != "今晚冲国服第一" || stLive.Anchor != "东北大鹌鹑" || stLive.Category != "英雄联盟" {
		t.Fatalf("unexpected live metadata: %+v", stLive)
	}
	if stLive.Cover != "https://img.douyucdn.cn/cover12821.jpg" || stLive.Avatar != "https://img.douyucdn.cn/av12821.jpg" {
		t.Fatalf("unexpected cover/avatar: %+v", stLive)
	}
	if mobileHits.Load() != 1 {
		t.Fatalf("expected 1 mobile lookup for 728, got %d", mobileHits.Load())
	}

	realRID, err := client.ResolveRealRID(ctx, "728")
	if err != nil || realRID != "12821" {
		t.Fatalf("ResolveRealRID(728) = %q, %v; want 12821", realRID, err)
	}
	if mobileHits.Load() != 1 {
		t.Fatalf("expected cached shortID lookup to avoid m.douyu.com, got %d hits", mobileHits.Load())
	}

	stReplay, err := client.CheckStatus(ctx, "288016")
	if err != nil || stReplay.State != "replay" || stReplay.Category != "LOL赛事" {
		t.Fatalf("CheckStatus(288016) = %+v, %v; want replay", stReplay, err)
	}

	stOff, err := client.CheckStatus(ctx, "55555")
	if err != nil || stOff.State != "offline" {
		t.Fatalf("CheckStatus(55555) = %+v, %v; want offline", stOff, err)
	}

	resolvedVanity, err := client.ResolveShortURL(ctx, "【东北大鹌鹑】快来围观 "+srv.URL+"/s/shareVanity")
	if err != nil || resolvedVanity != "12821" {
		t.Fatalf("ResolveShortURL(shareVanity) = %q, %v; want 12821", resolvedVanity, err)
	}

	resolvedTopic, err := client.ResolveShortURL(ctx, srv.URL+"/s/shareTopic")
	if err != nil || resolvedTopic != "288016" {
		t.Fatalf("ResolveShortURL(shareTopic) = %q, %v; want 288016", resolvedTopic, err)
	}
}

func TestResolveStreamCacheInvalidationRetryAndIntermediateUnlock(t *testing.T) {
	var (
		encVersion   atomic.Int32
		encFetchHits atomic.Int32
		requestedRts []string
		rtMu         sync.Mutex
	)
	encVersion.Store(1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/betard/9999":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"room": map[string]any{
					"room_id":         9999,
					"room_name":       "僵尸王冲冲冲",
					"nickname":        "YYF",
					"show_status":     1,
					"videoLoop":       0,
					"second_lvl_name": "DOTA2",
				},
			})
		case "/swf_api/homeH5Enc":
			encFetchHits.Add(1)
			v := encVersion.Load()
			verStr := fmt.Sprintf("ver_%d", v)
			js := buildRealisticObfuscatedEncJS(verStr, fmt.Sprintf("salt_%d", v))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": 0,
				"data": map[string]string{
					"room9999": js,
				},
			})
		case "/lapi/live/getH5Play/9999":
			_ = r.ParseForm()
			v := r.PostForm.Get("v")
			rate := r.PostForm.Get("rate")
			did := r.PostForm.Get("did")
			tt, _ := strconv.ParseInt(r.PostForm.Get("tt"), 10, 64)
			gotSign := r.PostForm.Get("sign")

			curVer := encVersion.Load()
			wantVer := fmt.Sprintf("ver_%d", curVer)
			if v != wantVer {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": -9,
					"msg":   "stale cipher version",
				})
				return
			}
			wantSign := expectedObfuscatedSign("9999", did, tt, wantVer, fmt.Sprintf("salt_%d", curVer))
			if gotSign != wantSign {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": -1,
					"msg":   "bad signature",
				})
				return
			}

			rtMu.Lock()
			requestedRts = append(requestedRts, rate)
			rtMu.Unlock()

			multirates := []map[string]any{
				{"name": "原画1080P60", "rate": 0, "bit": 10000},
				{"name": "蓝光8M", "rate": 8, "bit": 8000},
				{"name": "蓝光4M", "rate": 4, "bit": 4000},
				{"name": "超清", "rate": 3, "bit": 2500},
				{"name": "高清", "rate": 2, "bit": 1500},
			}
			cdns := []map[string]string{
				{"name": "主线路", "cdn": "ws-h5"},
				{"name": "备用线路", "cdn": "tct-h5"},
			}

			switch rate {
			case "0":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": 0,
					"data": map[string]any{
						"rtmp_url":     "http://openflv.douyucdn2.cn/live",
						"rtmp_live":    "9999r2.flv?wsAuth=guest2",
						"rtmp_cdn":     "ws-h5",
						"rate":         2,
						"multirates":   multirates,
						"cdnsWithName": cdns,
					},
				})
			case "8":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": 5,
					"msg":   "login required for 8M",
				})
			case "4":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": 0,
					"data": map[string]any{
						"rtmp_url":     "http://openflv.douyucdn2.cn/live/",
						"rtmp_live":    "/9999r4.flv?wsAuth=guest4m",
						"rtmp_cdn":     "ws-h5",
						"rate":         4,
						"multirates":   multirates,
						"cdnsWithName": cdns,
					},
				})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error": 0,
					"data": map[string]any{
						"rtmp_url":     "http://openflv.douyucdn2.cn/live",
						"rtmp_live":    "9999r" + rate + ".flv",
						"rtmp_cdn":     "ws-h5",
						"rate":         2,
						"multirates":   multirates,
						"cdnsWithName": cdns,
					},
				})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.Client(), func() string { return "dy_did=test_guest_did" })
	client.WebBaseURL = srv.URL

	ctx := context.Background()

	if _, err := client.Sign(ctx, "9999", "", 1765195200); err != nil {
		t.Fatalf("warm Sign: %v", err)
	}
	if encFetchHits.Load() != 1 {
		t.Fatalf("expected 1 initial homeH5Enc fetch, got %d", encFetchHits.Load())
	}
	encVersion.Store(2)

	res, err := client.ResolveStream(ctx, StreamOptions{
		RoomID:      "9999",
		AutoHighest: true,
	})
	if err != nil {
		t.Fatalf("ResolveStream failed: %v", err)
	}

	if encFetchHits.Load() != 2 {
		t.Fatalf("expected cache-purge retry to re-fetch homeH5Enc once (total 2), got %d", encFetchHits.Load())
	}

	rtMu.Lock()
	gotRates := append([]string(nil), requestedRts...)
	rtMu.Unlock()
	wantRates := []string{"0", "8", "4"}
	if strings.Join(gotRates, ",") != strings.Join(wantRates, ",") {
		t.Fatalf("intermediate tier probe sequence = %v, want %v", gotRates, wantRates)
	}

	wantFLV := "https://openflv.douyucdn2.cn/live/9999r4.flv?wsAuth=guest4m"
	if res.FlvURL != wantFLV {
		t.Fatalf("FlvURL = %q, want %q", res.FlvURL, wantFLV)
	}
	if res.State != "live" || res.Title != "僵尸王冲冲冲" || res.Anchor != "YYF" || res.Category != "DOTA2" {
		t.Fatalf("unexpected StreamResult metadata: %+v", res)
	}
	if res.Referer != "https://www.douyu.com/9999" {
		t.Fatalf("Referer = %q, want https://www.douyu.com/9999", res.Referer)
	}

	var activeQ *Quality
	for i := range res.Qualities {
		if res.Qualities[i].Active {
			activeQ = &res.Qualities[i]
		}
	}
	if activeQ == nil || activeQ.Rate != 4 || activeQ.Label != "蓝光4M" {
		t.Fatalf("expected active quality 蓝光4M (rate=4), got %+v", activeQ)
	}
	if len(res.Lines) != 2 || !res.Lines[0].Active || res.Lines[0].ID != "ws-h5" {
		t.Fatalf("unexpected CDN lines: %+v", res.Lines)
	}
}

func TestResolveStreamOfflineErrorMinus5SkipsCachePurge(t *testing.T) {
	var encHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/betard/7777":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"room": map[string]any{
					"room_id":     7777,
					"room_name":   "刚下播",
					"nickname":    "测试主播",
					"show_status": 1,
				},
			})
		case "/swf_api/homeH5Enc":
			encHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": 0,
				"data": map[string]string{
					"room7777": buildRealisticObfuscatedEncJS("v1", "s1"),
				},
			})
		case "/lapi/live/getH5Play/7777":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": -5,
				"msg":   "房间未开播",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.Client(), nil)
	client.WebBaseURL = srv.URL

	ctx := context.Background()
	if _, err := client.Sign(ctx, "7777", DefaultDID, 1765195200); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	res, err := client.ResolveStream(ctx, StreamOptions{RoomID: "7777", AutoHighest: true})
	if !errors.Is(err, ErrRoomOffline) {
		t.Fatalf("expected ErrRoomOffline, got %v", err)
	}
	if res.State != "offline" {
		t.Fatalf("expected res.State == offline, got %q", res.State)
	}
	if encHits.Load() != 1 {
		t.Fatalf("error=-5 (offline) must not purge cached signer or re-fetch homeH5Enc; hits=%d", encHits.Load())
	}
}

func TestResolveStreamPromotesCommercialCDNOverSCDN(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/betard/8888":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"room": map[string]any{
					"room_id":     8888,
					"room_name":   "CS2 Major",
					"nickname":    "Machine",
					"show_status": 1,
				},
			})
		case "/swf_api/homeH5Enc":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": 0,
				"data": map[string]string{
					"room8888": buildRealisticObfuscatedEncJS("v1", "s1"),
				},
			})
		case "/lapi/live/getH5Play/8888":
			_ = r.ParseForm()
			cdn := r.FormValue("cdn")
			rtmpCDN := "scdnctanhhf"
			rtmpURL := "http://edgesrv.example.com:8443/live"
			if cdn == "hw-h5" {
				rtmpCDN = "hw-h5"
				rtmpURL = "https://hw3.douyucdn2.cn/live"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": 0,
				"data": map[string]any{
					"room_id":   8888,
					"rtmp_url":  rtmpURL,
					"rtmp_live": "8888.flv",
					"rtmp_cdn":  rtmpCDN,
					"rate":      0,
					"multirates": []map[string]any{
						{"name": "原画1080P60", "rate": 0},
					},
					"cdnsWithName": []map[string]any{
						{"name": "主线路", "cdn": "scdnctanhhf"},
						{"name": "备用线路5", "cdn": "hw-h5"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.Client(), nil)
	client.WebBaseURL = srv.URL

	res, err := client.ResolveStream(context.Background(), StreamOptions{RoomID: "8888", AutoHighest: true})
	if err != nil {
		t.Fatalf("ResolveStream: %v", err)
	}
	if !strings.HasPrefix(res.FlvURL, "https://hw3.douyucdn2.cn/live/") {
		t.Fatalf("expected commercial CDN hw-h5 URL, got %q", res.FlvURL)
	}
	if len(res.Lines) != 2 || !res.Lines[1].Active || res.Lines[1].ID != "hw-h5" {
		t.Fatalf("expected hw-h5 marked active, got %+v", res.Lines)
	}
}

func TestSTTCodecConcatenatedColorsSuperChatUnescapeAndCap(t *testing.T) {
	rawCmd := "type@=loginreq/roomid@=288016/"
	pkt := EncodeSTT(rawCmd)
	wantTotal := 12 + len(rawCmd) + 1
	if len(pkt) != wantTotal {
		t.Fatalf("EncodeSTT len = %d, want %d", len(pkt), wantTotal)
	}
	wantPktLen := uint32(len(rawCmd) + 9)
	if got0 := binary.LittleEndian.Uint32(pkt[0:4]); got0 != wantPktLen {
		t.Fatalf("header len[0:4] = %d, want %d", got0, wantPktLen)
	}
	if got1 := binary.LittleEndian.Uint32(pkt[4:8]); got1 != wantPktLen {
		t.Fatalf("header len[4:8] = %d, want %d", got1, wantPktLen)
	}
	if msgType := binary.LittleEndian.Uint16(pkt[8:10]); msgType != 689 {
		t.Fatalf("header msgType = %d, want 689", msgType)
	}
	if pkt[10] != 0 || pkt[11] != 0 || pkt[len(pkt)-1] != 0 {
		t.Fatalf("expected zero encrypt/reserved/trailing NUL bytes")
	}

	longCJK := strings.Repeat("弹幕", 55)
	var stream bytes.Buffer
	frames := []string{
		"type@=uenter/rid@=288016/nn@=路人/",
		"type@=chatmsg/cid@=c1/nn@=Uzi@A01/txt@=666@S777 @AS @A@S/col@=1/",
		"type@=chatmsg/cid@=c2/nn@=User2/txt@=蓝字/col@=2/",
		"type@=chatmsg/cid@=c3/nn@=User3/txt@=绿字/col@=3/",
		"type@=chatmsg/cid@=c4/nn@=User4/txt@=橙字/col@=4/",
		"type@=chatmsg/cid@=c5/nn@=User5/txt@=紫字/col@=5/",
		"type@=chatmsg/cid@=c6/nn@=User6/txt@=粉字/col@=6/",
		"type@=chatmsg/cid@=c7/nn@=UserWhite/txt@=  多空格\t\n换行  测试  /",
		"type@=comm_chatmsg/cid@=sc1/nn@=老板@AVIP/content@=全军出击@S冲/",
		"type@=chatmsg/cid@=c8/nn@=长文本/txt@=" + longCJK + "/",
	}
	for _, f := range frames {
		stream.Write(EncodeSTT(f))
	}

	msgs := DecodeSTTFrames(stream.Bytes())
	if len(msgs) != 9 {
		t.Fatalf("DecodeSTTFrames count = %d, want 9: %+v", len(msgs), msgs)
	}

	if msgs[0].ID != "c1" || msgs[0].User != "Uzi@01" || msgs[0].Text != "666/777 @S @/" || msgs[0].Color != 0xff4d4f || msgs[0].SuperChat {
		t.Fatalf("msg[0] mismatch: %+v", msgs[0])
	}
	wantColors := []uint32{0xff4d4f, 0x38bdf8, 0x4ade80, 0xfb923c, 0xc084fc, 0xf472b6, 0}
	for i, wc := range wantColors {
		if msgs[i].Color != wc {
			t.Fatalf("msg[%d] color = 0x%06x, want 0x%06x", i, msgs[i].Color, wc)
		}
	}
	if msgs[6].Text != "多空格 换行 测试" {
		t.Fatalf("whitespace collapse failed: got %q", msgs[6].Text)
	}
	if !msgs[7].SuperChat || msgs[7].User != "老板@VIP" || msgs[7].Text != "[SC] 全军出击/冲" || msgs[7].Color != 0xfbbf24 {
		t.Fatalf("SuperChat msg[7] mismatch: %+v", msgs[7])
	}
	if rc := utf8.RuneCountInString(msgs[8].Text); rc != 80 {
		t.Fatalf("expected 80-rune truncation, got %d runes (%q)", rc, msgs[8].Text)
	}

	var burst bytes.Buffer
	for i := 0; i < 245; i++ {
		burst.Write(EncodeSTT(fmt.Sprintf("type@=chatmsg/nn@=u%d/txt@=m%d/", i, i)))
	}
	capped := DecodeSTTFrames(burst.Bytes())
	if len(capped) != 200 {
		t.Fatalf("expected 200-message cap per packet, got %d", len(capped))
	}

	var evil [16]byte
	binary.LittleEndian.PutUint32(evil[0:4], 0xffffffff)
	if out := DecodeSTTFrames(evil[:]); len(out) != 0 {
		t.Fatalf("expected empty output on overflow packet, got %d", len(out))
	}
	binary.LittleEndian.PutUint32(evil[0:4], 3)
	if out := DecodeSTTFrames(evil[:]); len(out) != 0 {
		t.Fatalf("expected empty output on short pktLen, got %d", len(out))
	}
}

func TestConnectDanmakuHandshakeHeartbeatAndReconnectBackoff(t *testing.T) {
	wantBackoffs := []time.Duration{
		3000 * time.Millisecond,
		4800 * time.Millisecond,
		7680 * time.Millisecond,
		12288 * time.Millisecond,
		19660800 * time.Microsecond,
		30 * time.Second,
		30 * time.Second,
	}
	for n, want := range wantBackoffs {
		got := reconnectBackoff(n)
		diff := got - want
		if diff < 0 {
			diff = -diff
		}
		if diff > time.Millisecond {
			t.Fatalf("reconnectBackoff(%d) = %v, want %v", n, got, want)
		}
	}

	var (
		connAttempts atomic.Int32
		loginReqs    atomic.Int32
		joinGroups   atomic.Int32
		heartbeats   atomic.Int32
	)

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt := connAttempts.Add(1)
		if attempt <= 2 {
			http.Error(w, "upstream overloaded", http.StatusServiceUnavailable)
			return
		}

		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		rctx := r.Context()
		expectedReads := 2
		if attempt == 3 {
			expectedReads = 3
		}
		for i := 0; i < expectedReads; i++ {
			_, data, rerr := conn.Read(rctx)
			if rerr != nil {
				return
			}
			if len(data) < 13 {
				continue
			}
			payload := string(data[12 : len(data)-1])
			switch {
			case strings.Contains(payload, "type@=loginreq/roomid@=12821/"):
				loginReqs.Add(1)
			case strings.Contains(payload, "type@=joingroup/rid@=12821/gid@=-9999/"):
				joinGroups.Add(1)
			case strings.Contains(payload, "type@=mrkl/"):
				heartbeats.Add(1)
			}
		}

		if attempt == 3 {
			var batch bytes.Buffer
			batch.Write(EncodeSTT("type@=loginres/userid@=0/"))
			batch.Write(EncodeSTT("type@=chatmsg/nn@=鹌鹑蛋/txt@=终于连上了@S666/col@=2/"))
			batch.Write(EncodeSTT("type@=comm_chatmsg/nn@=榜一大哥/txt@=老板大气/"))
			_ = conn.Write(rctx, websocket.MessageBinary, batch.Bytes())
			_ = conn.Close(websocket.StatusGoingAway, "rotate node")
			return
		}

		_ = conn.Write(rctx, websocket.MessageBinary, EncodeSTT("type@=chatmsg/nn@=重连水友/txt@=重连成功/col@=3/"))
		_, _, _ = conn.Read(rctx)
	}))
	defer wsSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/betard/728":
			_, _ = w.Write([]byte(`not json`))
		case "/728":
			_, _ = w.Write([]byte(`{"rid":12821}`))
		case "/betard/12821":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"room": map[string]any{"room_id": 12821, "show_status": 1},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	u, _ := url.Parse(wsSrv.URL)
	u.Scheme = "ws"

	var (
		sleepMu      sync.Mutex
		recordedWait []time.Duration
		received     []DanmakuMsg
		recvMu       sync.Mutex
	)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := NewClient(apiSrv.Client(), nil)
	client.WebBaseURL = apiSrv.URL
	client.MobileBaseURL = apiSrv.URL
	client.WSURL = u.String()
	client.heartbeatInterval = 15 * time.Millisecond
	client.sleepFn = func(ctx context.Context, d time.Duration) error {
		sleepMu.Lock()
		recordedWait = append(recordedWait, d)
		sleepMu.Unlock()
		return ctx.Err()
	}

	err := client.ConnectDanmaku(ctx, "728", func(m DanmakuMsg) {
		recvMu.Lock()
		received = append(received, m)
		count := len(received)
		recvMu.Unlock()
		if count >= 3 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ConnectDanmaku returned %v, want context.Canceled", err)
	}

	if loginReqs.Load() < 2 || joinGroups.Load() < 2 {
		t.Fatalf("expected >=2 loginreq and joingroup frames across reconnect, got login=%d join=%d",
			loginReqs.Load(), joinGroups.Load())
	}
	if heartbeats.Load() < 1 {
		t.Fatalf("expected mrkl heartbeat frame to be sent, got %d", heartbeats.Load())
	}

	recvMu.Lock()
	defer recvMu.Unlock()
	if len(received) != 3 {
		t.Fatalf("received %d messages, want 3: %+v", len(received), received)
	}
	if received[0].User != "鹌鹑蛋" || received[0].Text != "终于连上了/666" || received[0].Color != 0x38bdf8 {
		t.Fatalf("received[0] = %+v", received[0])
	}
	if !received[1].SuperChat || received[1].Text != "[SC] 老板大气" || received[1].Color != 0xfbbf24 {
		t.Fatalf("received[1] = %+v", received[1])
	}
	if received[2].User != "重连水友" || received[2].Text != "重连成功" || received[2].Color != 0x4ade80 {
		t.Fatalf("received[2] = %+v", received[2])
	}

	sleepMu.Lock()
	defer sleepMu.Unlock()
	if len(recordedWait) != 3 {
		t.Fatalf("recorded backoff waits = %v, want 3 entries", recordedWait)
	}
	if recordedWait[0] != 3*time.Second || recordedWait[1] != 4800*time.Millisecond || recordedWait[2] != 3*time.Second {
		t.Fatalf("unexpected backoff sequence %v, want [3s 4.8s 3s]", recordedWait)
	}
}

func TestDouyuFilterAIDanmakuAndParrotDiscard(t *testing.T) {
	var stream bytes.Buffer
	frames := []string{
		"type@=chatmsg/rid@=138243/nn@=ai1/txt@=隐藏AI弹幕/iaid@=1/dms@=4/",
		"type@=chatmsg/rid@=138243/nn@=ai2/txt@=AI助手弹幕/dat@=4096/dms@=4/",
		"type@=chatmsg/rid@=138243/nn@=bot1/txt@=机器人弹幕/robot@=1/dms@=4/",
		"type@=chatmsg/rid@=138243/nn@=parrot1/txt@=复读机1/pdg@=25/pdk@=10/",
		"type@=chatmsg/rid@=138243/nn@=parrot2/txt@=复读机2/pdg@=76/pdk@=85/",
		"type@=chatmsg/rid@=138243/nn@=parrot3/txt@=复读机3/pdg@=40/pdk@=20/",
		"type@=chatmsg/rid@=138243/nn@=human1/txt@=正常水友/iaid@=0/dat@=0/robot@=0/pdg@=45/pdk@=17/",
		"type@=chatmsg/rid@=138243/nn@=human2/txt@=无pdg字段的正常水友/",
		"type@=comm_chatmsg/cid@=sc_ai/chatmsg@=nn@A=ai_sc@Stxt@A=不该出现的SC@Siaid@A=1@S/",
		"type@=comm_chatmsg/cid@=sc_ok/chatmsg@=nn@A=normal_sc@Stxt@A=正常SC@S/",
	}
	for _, f := range frames {
		stream.Write(EncodeSTT(f))
	}

	rules := []parrotDiscardRule{
		{
			Key:      "pdg",
			headPat:  []byte("pdg@="),
			slashPat: []byte("/pdg@="),
			Ranges:   []parrotRange{{From: 1, To: 25}, {From: 76, To: 99}},
		},
		{
			Key:      "pdk",
			headPat:  []byte("pdk@="),
			slashPat: []byte("/pdk@="),
			Ranges:   []parrotRange{{From: 20, To: 70}},
		},
	}

	got := decodeSTTFramesFiltered(stream.Bytes(), time.Unix(1_700_000_000, 0), rules)
	if len(got) != 3 {
		t.Fatalf("filtered count = %d, want 3: %+v", len(got), got)
	}
	if got[0].Text != "正常水友" || got[1].Text != "无pdg字段的正常水友" || got[2].Text != "[SC] 正常SC" {
		t.Fatalf("unexpected remaining messages: %+v", got)
	}
}

func TestConnectDanmakuFetchesParrotDiscardAndFilters(t *testing.T) {
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		rctx := r.Context()
		for i := 0; i < 2; i++ {
			if _, _, err := conn.Read(rctx); err != nil {
				return
			}
		}

		var batch bytes.Buffer
		batch.Write(EncodeSTT("type@=chatmsg/nn@=ai_hidden/txt@=AI1/iaid@=1/"))
		batch.Write(EncodeSTT("type@=chatmsg/nn@=ai_assist/txt@=AI2/dat@=4096/"))
		batch.Write(EncodeSTT("type@=chatmsg/nn@=parrot/txt@=AI3/pdg@=10/pdk@=50/"))
		batch.Write(EncodeSTT("type@=chatmsg/nn@=real_user/txt@=真人发言/pdg@=50/pdk@=85/"))
		_ = conn.Write(rctx, websocket.MessageBinary, batch.Bytes())
		_, _, _ = conn.Read(rctx)
	}))
	defer wsSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/betard/138243":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"room": map[string]any{"room_id": 138243, "show_status": 1},
			})
		case "/wgapi/live/liveweb/roomapi/biz/getSwitch":
			_, _ = w.Write([]byte(`{"code":0,"data":{"parrot_discard":[{"key":"pdg","range":[{"from":"1","to":"25"},{"from":76,"to":99}]},{"key":"pdk","range":[{"from":"20","to":"70"}]}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	u, _ := url.Parse(wsSrv.URL)
	u.Scheme = "ws"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := NewClient(apiSrv.Client(), nil)
	client.WebBaseURL = apiSrv.URL
	client.MobileBaseURL = apiSrv.URL
	client.WSURL = u.String()

	var (
		mu       sync.Mutex
		received []DanmakuMsg
	)
	err := client.ConnectDanmaku(ctx, "138243", func(m DanmakuMsg) {
		mu.Lock()
		received = append(received, m)
		mu.Unlock()
		cancel()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ConnectDanmaku returned %v, want context.Canceled", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 || received[0].User != "real_user" || received[0].Text != "真人发言" {
		t.Fatalf("unexpected received messages: %+v", received)
	}
}

func TestConnectDanmakuRetriesParrotDiscardAndAppliesLive(t *testing.T) {
	var switchCalls atomic.Int32
	switchRecovered := make(chan struct{})

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		rctx := r.Context()
		for i := 0; i < 2; i++ {
			if _, _, err := conn.Read(rctx); err != nil {
				return
			}
		}

		// Wait until background getSwitch retry succeeds, then send bot + real user on the same WS session.
		select {
		case <-switchRecovered:
		case <-rctx.Done():
			return
		}

		var batch bytes.Buffer
		batch.Write(EncodeSTT("type@=chatmsg/nn@=bot_user/txt@=AI水军/pdg@=10/pdk@=50/"))
		batch.Write(EncodeSTT("type@=chatmsg/nn@=real_user/txt@=恢复后真人发言/pdg@=50/pdk@=85/"))
		_ = conn.Write(rctx, websocket.MessageBinary, batch.Bytes())
		_, _, _ = conn.Read(rctx)
	}))
	defer wsSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/betard/217331":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"room": map[string]any{"room_id": 217331, "show_status": 1},
			})
		case "/wgapi/live/liveweb/roomapi/biz/getSwitch":
			if switchCalls.Add(1) == 1 {
				http.Error(w, "temporary error", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"parrot_discard":[{"key":"pdg","range":[{"from":"1","to":"25"}]}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	u, _ := url.Parse(wsSrv.URL)
	u.Scheme = "ws"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := NewClient(apiSrv.Client(), nil)
	client.WebBaseURL = apiSrv.URL
	client.MobileBaseURL = apiSrv.URL
	client.WSURL = u.String()
	client.switchRetryInterval = 15 * time.Millisecond
	var loadedOnce sync.Once
	client.onSwitchLoaded = func() {
		loadedOnce.Do(func() { close(switchRecovered) })
	}

	var (
		mu       sync.Mutex
		received []DanmakuMsg
	)
	err := client.ConnectDanmaku(ctx, "217331", func(m DanmakuMsg) {
		mu.Lock()
		received = append(received, m)
		mu.Unlock()
		cancel()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ConnectDanmaku returned %v, want context.Canceled", err)
	}
	if calls := switchCalls.Load(); calls < 2 {
		t.Fatalf("expected >=2 getSwitch calls after initial failure, got %d", calls)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 || received[0].User != "real_user" || received[0].Text != "恢复后真人发言" {
		t.Fatalf("unexpected received messages after retry recovery: %+v", received)
	}
}

func BenchmarkDouyuSignCached(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": 0,
			"data": map[string]string{
				"room288016": buildRealisticObfuscatedEncJS("250120261208", "bench_salt"),
			},
		})
	}))
	defer srv.Close()

	client := NewClient(srv.Client(), nil)
	client.WebBaseURL = srv.URL
	ctx := context.Background()

	warm, err := client.Sign(ctx, "288016", DefaultDID, 1765195200)
	if err != nil || !strings.Contains(warm, "sign=") {
		b.Fatalf("warm Sign failed: %q, %v", warm, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := client.Sign(ctx, "288016", DefaultDID, 1765195200+int64(i))
		if err != nil || len(out) < 60 {
			b.Fatalf("Sign failed on iter %d: %q, %v", i, out, err)
		}
	}
}

func BenchmarkDecodeSTT(b *testing.B) {
	var pkt bytes.Buffer
	pkt.Write(EncodeSTT("type@=uenter/rid@=288016/uid@=1001/nn@=进房观众/level@=18/"))
	pkt.Write(EncodeSTT("type@=dgb/rid@=288016/gfid@=824/nn@=送礼水友/"))
	pkt.Write(EncodeSTT("type@=chatmsg/rid@=288016/uid@=9901/nn@=Uzi@A01/txt@=这波团战太猛了@S666666/cid@=9a8b7c/col@=1/level@=32/"))
	pkt.Write(EncodeSTT("type@=chatmsg/rid@=288016/uid@=9902/nn@=普通观众/txt@=一波了！！/cid@=9a8b7d/col@=0/level@=12/"))
	pkt.Write(EncodeSTT("type@=comm_chatmsg/rid@=288016/nn@=金主老板/content@=加油冲冠军/cid@=sc99/"))
	raw := pkt.Bytes()

	if got := DecodeSTTFrames(raw); len(got) != 3 {
		b.Fatalf("sanity check: expected 3 decoded messages, got %d", len(got))
	}

	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		msgs := DecodeSTTFrames(raw)
		if len(msgs) != 3 {
			b.Fatalf("unexpected decoded count %d", len(msgs))
		}
	}
}
