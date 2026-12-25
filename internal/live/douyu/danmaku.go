package douyu

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"douyin/internal/live"
)

const (
	defaultHeartbeatInterval   = 45 * time.Second
	wsDialTimeout              = 10 * time.Second
	wsWriteTimeout             = 8 * time.Second
	wsMaxReadBytes             = 4 << 20
	switchConfigTimeout        = 6 * time.Second
	defaultSwitchRetryInterval = 5 * time.Second
	switchMaxRetries           = 5
	switchRetryMaxDelay        = 30 * time.Second

	reconnectBaseDelay = 3 * time.Second
	reconnectMaxDelay  = 30 * time.Second
	reconnectFactor    = 1.6
)

// ConnectDanmaku connects to Douyu's STT binary WebSocket stream for roomID,
// sending loginreq, joingroup (gid=-9999), and 45s mrkl heartbeats, and
// automatically reconnecting with exponential backoff (3s * 1.6^n capped at 30s)
// until ctx is canceled.
func (c *Client) ConnectDanmaku(ctx context.Context, roomID string, onMsg func(DanmakuMsg)) error {
	clean := strings.TrimSpace(roomID)
	if clean == "" {
		return errors.New("douyu: empty room id")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	realRID, err := c.ResolveRealRID(ctx, clean)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		realRID = clean
	}

	var rulesPtr atomic.Pointer[[]parrotDiscardRule]
	retryCtx, cancelRetry := context.WithCancel(ctx)
	var retryWG sync.WaitGroup
	defer func() {
		cancelRetry()
		retryWG.Wait()
	}()

	if rules, ferr := c.fetchParrotDiscard(ctx, realRID); ferr == nil {
		rulesPtr.Store(&rules)
		if c.onSwitchLoaded != nil {
			c.onSwitchLoaded()
		}
		if len(rules) > 0 {
			log.Printf("live: douyu %s parrot_discard loaded rules=%d", realRID, len(rules))
		}
	} else if ctx.Err() == nil {
		log.Printf("live: douyu %s getSwitch failed (will retry): %v", realRID, ferr)
		retryWG.Add(1)
		go func() {
			defer retryWG.Done()
			c.retryFetchParrotDiscard(retryCtx, realRID, &rulesPtr)
		}()
	}

	attempt := 0
	for ctx.Err() == nil {
		if attempt > 0 && rulesPtr.Load() == nil {
			if rules, ferr := c.fetchParrotDiscard(ctx, realRID); ferr == nil {
				rulesPtr.Store(&rules)
				log.Printf("live: douyu %s parrot_discard recovered on reconnect rules=%d", realRID, len(rules))
			}
		}
		receivedAny, sessErr := c.runDanmakuSession(ctx, realRID, &rulesPtr, onMsg)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		live.NotifyDanmakuStatus(ctx, false, sessErr)
		if receivedAny {
			attempt = 0
		}
		delay := reconnectBackoff(attempt)
		attempt++
		if serr := c.sleep(ctx, delay); serr != nil {
			return serr
		}
	}
	return ctx.Err()
}

func reconnectBackoff(attempt int) time.Duration {
	if attempt <= 0 {
		return reconnectBaseDelay
	}
	if attempt >= 5 {
		return reconnectMaxDelay
	}
	scaled := float64(reconnectBaseDelay) * math.Pow(reconnectFactor, float64(attempt))
	d := time.Duration(math.Round(scaled))
	if d > reconnectMaxDelay {
		return reconnectMaxDelay
	}
	return d
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if c.sleepFn != nil {
		return c.sleepFn(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) wsHTTPClient() *http.Client {
	if c.httpClient == nil {
		return nil
	}
	if c.httpClient.Timeout == 0 {
		return c.httpClient
	}
	return &http.Client{
		Transport:     c.httpClient.Transport,
		CheckRedirect: c.httpClient.CheckRedirect,
		Jar:           c.httpClient.Jar,
	}
}

func (c *Client) retryFetchParrotDiscard(ctx context.Context, realRID string, rulesPtr *atomic.Pointer[[]parrotDiscardRule]) {
	base := c.switchRetryInterval
	if base <= 0 {
		base = defaultSwitchRetryInterval
	}
	for i := 1; i <= switchMaxRetries; i++ {
		if rulesPtr.Load() != nil || ctx.Err() != nil {
			return
		}
		delay := min(time.Duration(i)*base, switchRetryMaxDelay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if rulesPtr.Load() != nil || ctx.Err() != nil {
			return
		}
		rules, err := c.fetchParrotDiscard(ctx, realRID)
		if err == nil {
			rulesPtr.Store(&rules)
			if c.onSwitchLoaded != nil {
				c.onSwitchLoaded()
			}
			log.Printf("live: douyu %s parrot_discard recovered rules=%d (attempt=%d)", realRID, len(rules), i)
			return
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("live: douyu %s getSwitch retry %d/%d failed: %v", realRID, i, switchMaxRetries, err)
	}
}

func (c *Client) runDanmakuSession(ctx context.Context, realRID string, rulesPtr *atomic.Pointer[[]parrotDiscardRule], onMsg func(DanmakuMsg)) (bool, error) {
	dialCtx, cancelDial := context.WithTimeout(ctx, wsDialTimeout)
	conn, _, err := websocket.Dial(dialCtx, c.wsEndpoint(), &websocket.DialOptions{
		HTTPClient: c.wsHTTPClient(),
		HTTPHeader: http.Header{
			"User-Agent": {DesktopUA},
			"Origin":     {"https://www.douyu.com"},
		},
	})
	cancelDial()
	if err != nil {
		return false, err
	}
	conn.SetReadLimit(wsMaxReadBytes)
	defer func() {
		_ = conn.CloseNow()
	}()

	loginPkt := EncodeSTT("type@=loginreq/roomid@=" + realRID + "/")
	if err := c.writeWSFrame(ctx, conn, loginPkt); err != nil {
		return false, err
	}
	joinPkt := EncodeSTT("type@=joingroup/rid@=" + realRID + "/gid@=-9999/")
	if err := c.writeWSFrame(ctx, conn, joinPkt); err != nil {
		return false, err
	}
	live.NotifyDanmakuStatus(ctx, true, nil)

	sessCtx, cancelSess := context.WithCancel(ctx)
	defer cancelSess()

	hbInterval := c.heartbeatInterval
	if hbInterval <= 0 {
		hbInterval = defaultHeartbeatInterval
	}
	hbPkt := EncodeSTT("type@=mrkl/")

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tk := time.NewTicker(hbInterval)
		defer tk.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-tk.C:
				if err := c.writeWSFrame(sessCtx, conn, hbPkt); err != nil {
					cancelSess()
					return
				}
			}
		}
	}()

	receivedAny := false
	for {
		_, data, rerr := conn.Read(sessCtx)
		if rerr != nil {
			cancelSess()
			wg.Wait()
			return receivedAny, rerr
		}
		receivedAny = true
		var discardRules []parrotDiscardRule
		if rulesPtr != nil {
			if loaded := rulesPtr.Load(); loaded != nil {
				discardRules = *loaded
			}
		}
		msgs := decodeSTTFramesFiltered(data, c.now(), discardRules)
		if onMsg != nil {
			for _, m := range msgs {
				onMsg(m)
			}
		}
	}
}

type switchFlexInt struct {
	val int
	ok  bool
}

func (f *switchFlexInt) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		u, err := strconv.Unquote(s)
		if err != nil {
			return err
		}
		s = strings.TrimSpace(u)
	}
	if s == "" {
		return nil
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	f.val = v
	f.ok = true
	return nil
}

type douyuSwitchResponse struct {
	Code int `json:"code"`
	Data struct {
		ParrotDiscard []struct {
			Key   string `json:"key"`
			Range []struct {
				From switchFlexInt `json:"from"`
				To   switchFlexInt `json:"to"`
			} `json:"range"`
		} `json:"parrot_discard"`
	} `json:"data"`
}

func (c *Client) fetchParrotDiscard(ctx context.Context, realRID string) ([]parrotDiscardRule, error) {
	if c.httpClient == nil || strings.TrimSpace(realRID) == "" {
		return nil, nil
	}
	qctx, cancel := context.WithTimeout(ctx, switchConfigTimeout)
	defer cancel()

	endpoint := c.webBase() + "/wgapi/live/liveweb/roomapi/biz/getSwitch?rid=" + url.QueryEscape(realRID)
	body, err := c.doGet(qctx, endpoint, DesktopUA, c.roomReferer(realRID), "")
	if err != nil {
		return nil, err
	}
	var parsed douyuSwitchResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode getSwitch: %w", err)
	}
	if parsed.Code != 0 {
		return nil, fmt.Errorf("getSwitch code=%d", parsed.Code)
	}
	var rules []parrotDiscardRule
	for _, rawRule := range parsed.Data.ParrotDiscard {
		key := strings.TrimSpace(rawRule.Key)
		if key == "" {
			continue
		}
		var ranges []parrotRange
		for _, r := range rawRule.Range {
			if r.From.ok && r.To.ok && r.From.val <= r.To.val {
				ranges = append(ranges, parrotRange{From: r.From.val, To: r.To.val})
			}
		}
		if len(ranges) == 0 {
			continue
		}
		rules = append(rules, parrotDiscardRule{
			Key:      key,
			headPat:  []byte(key + "@="),
			slashPat: []byte("/" + key + "@="),
			Ranges:   ranges,
		})
	}
	return rules, nil
}

func (c *Client) writeWSFrame(ctx context.Context, conn *websocket.Conn, pkt []byte) error {
	wctx, cancel := context.WithTimeout(ctx, wsWriteTimeout)
	defer cancel()
	return conn.Write(wctx, websocket.MessageBinary, pkt)
}
