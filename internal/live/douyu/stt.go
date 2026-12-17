package douyu

import (
	"bytes"
	"encoding/binary"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"douyin/internal/live"
)

const (
	sttHeaderSize        = 12
	sttClientMsgType     = 689
	maxMessagesPerPacket = 200
	maxDanmakuTextRunes  = 80
	superChatColor       = 0xfbbf24
)

var (
	sttChatSig       = []byte("chatmsg/")
	sttVoiceTrltSig  = []byte("voice_trlt/")
	sttHeadChat      = []byte("type@=chatmsg/")
	sttSlashChat     = []byte("/type@=chatmsg/")
	sttHeadCommChat  = []byte("type@=comm_chatmsg/")
	sttSlashCommChat = []byte("/type@=comm_chatmsg/")
	sttHeadVoiceTrlt = []byte("type@=voice_trlt/")
	sttSlashVoiceTr  = []byte("/type@=voice_trlt/")

	sttHeadNN       = []byte("nn@=")
	sttSlashNN      = []byte("/nn@=")
	sttHeadTxt      = []byte("txt@=")
	sttSlashTxt     = []byte("/txt@=")
	sttHeadContent  = []byte("content@=")
	sttSlashContent = []byte("/content@=")
	sttHeadCol      = []byte("col@=")
	sttSlashCol     = []byte("/col@=")
	sttHeadCID      = []byte("cid@=")
	sttSlashCID     = []byte("/cid@=")
	sttHeadIAID     = []byte("iaid@=")
	sttSlashIAID    = []byte("/iaid@=")
	sttHeadDat      = []byte("dat@=")
	sttSlashDat     = []byte("/dat@=")
	sttHeadRobot    = []byte("robot@=")
	sttSlashRobot   = []byte("/robot@=")
)

const (
	douyuAIDanmakuDat = 4096
)

type parrotRange struct {
	From int
	To   int
}

type parrotDiscardRule struct {
	Key      string
	headPat  []byte
	slashPat []byte
	Ranges   []parrotRange
}

// EncodeSTT frames a Douyu STT command string into a 12-byte little-endian binary packet
// with trailing NUL byte (msgType=689 client-to-server).
func EncodeSTT(body string) []byte {
	pktLen := uint32(len(body) + 9)
	out := make([]byte, sttHeaderSize+len(body)+1)
	binary.LittleEndian.PutUint32(out[0:4], pktLen)
	binary.LittleEndian.PutUint32(out[4:8], pktLen)
	binary.LittleEndian.PutUint16(out[8:10], sttClientMsgType)
	out[10] = 0
	out[11] = 0
	copy(out[sttHeaderSize:], body)
	out[sttHeaderSize+len(body)] = 0
	return out
}

// DecodeSTTFrames decodes one or more concatenated Douyu STT binary frames,
// extracting up to 200 chatmsg and comm_chatmsg (SuperChat) items per packet.
func DecodeSTTFrames(buf []byte) []DanmakuMsg {
	return decodeSTTFramesAt(buf, time.Now())
}

func decodeSTTFramesAt(buf []byte, at time.Time) []DanmakuMsg {
	return decodeSTTFramesFiltered(buf, at, nil)
}

func decodeSTTFramesFiltered(buf []byte, at time.Time, discardRules []parrotDiscardRule) []DanmakuMsg {
	var out []DanmakuMsg
	off := 0
	for off+sttHeaderSize <= len(buf) && len(out) < maxMessagesPerPacket {
		pktLen := int(binary.LittleEndian.Uint32(buf[off : off+4]))
		if pktLen < 8 || pktLen > len(buf)-4-off {
			break
		}
		frameEnd := off + 4 + pktLen
		payloadEnd := frameEnd
		if payloadEnd > off+sttHeaderSize && buf[payloadEnd-1] == 0 {
			payloadEnd--
		}
		rawSlice := buf[off+sttHeaderSize : payloadEnd]
		off = frameEnd

		if !bytes.Contains(rawSlice, sttChatSig) && !bytes.Contains(rawSlice, sttVoiceTrltSig) {
			continue
		}
		if !utf8.Valid(rawSlice) {
			continue
		}

		if hasSTTMarker(rawSlice, sttHeadVoiceTrlt, sttSlashVoiceTr) {
			out = appendDouyuVoiceTrltSC(out, string(rawSlice), at)
			continue
		}

		isSC := hasSTTMarker(rawSlice, sttHeadCommChat, sttSlashCommChat)
		if !isSC && !hasSTTMarker(rawSlice, sttHeadChat, sttSlashChat) {
			continue
		}

		if isSC {
			if msg, ok := parseDouyuCommChatSC(string(rawSlice), at, discardRules); ok {
				out = append(out, msg)
			}
			continue
		}

		if shouldDropDouyuChatSlice(rawSlice, discardRules) {
			continue
		}

		var rawTextBytes []byte
		if v, ok := extractSTTFieldBytes(rawSlice, sttHeadTxt, sttSlashTxt); ok {
			rawTextBytes = v
		} else if v, ok := extractSTTFieldBytes(rawSlice, sttHeadContent, sttSlashContent); ok {
			rawTextBytes = v
		}
		clean := normalizeDanmakuText(unescapeSTTBytes(rawTextBytes))
		if clean == "" {
			continue
		}

		var user string
		if nnBytes, ok := extractSTTFieldBytes(rawSlice, sttHeadNN, sttSlashNN); ok {
			user = strings.TrimSpace(unescapeSTTBytes(nnBytes))
		}

		var msgID string
		if cidBytes, ok := extractSTTFieldBytes(rawSlice, sttHeadCID, sttSlashCID); ok {
			msgID = strings.TrimSpace(unescapeSTTBytes(cidBytes))
		}

		var color uint32
		if colBytes, ok := extractSTTFieldBytes(rawSlice, sttHeadCol, sttSlashCol); ok {
			color = mapDouyuColor(colBytes)
		}

		out = append(out, DanmakuMsg{
			ID:    msgID,
			User:  user,
			Text:  clean,
			Color: color,
			At:    at,
		})
	}
	return out
}

func shouldDropDouyuChatSlice(raw []byte, discardRules []parrotDiscardRule) bool {
	if b, ok := extractSTTFieldBytes(raw, sttHeadIAID, sttSlashIAID); ok {
		if v, vok := parseSTTIntBytes(b); vok && v == 1 {
			return true
		}
	}
	if b, ok := extractSTTFieldBytes(raw, sttHeadDat, sttSlashDat); ok {
		if v, vok := parseSTTIntBytes(b); vok && v == douyuAIDanmakuDat {
			return true
		}
	}
	if b, ok := extractSTTFieldBytes(raw, sttHeadRobot, sttSlashRobot); ok {
		if v, vok := parseSTTIntBytes(b); vok && v == 1 {
			return true
		}
	}
	for _, rule := range discardRules {
		if len(rule.headPat) == 0 {
			continue
		}
		if b, ok := extractSTTFieldBytes(raw, rule.headPat, rule.slashPat); ok {
			if v, vok := parseSTTIntBytes(b); vok && rule.matches(v) {
				return true
			}
		}
	}
	return false
}

func shouldDropDouyuChatMaps(discardRules []parrotDiscardRule, maps ...map[string]string) bool {
	for _, m := range maps {
		if len(m) == 0 {
			continue
		}
		if v, ok := parseSTTIntString(m["iaid"]); ok && v == 1 {
			return true
		}
		if v, ok := parseSTTIntString(m["dat"]); ok && v == douyuAIDanmakuDat {
			return true
		}
		if v, ok := parseSTTIntString(m["robot"]); ok && v == 1 {
			return true
		}
		for _, rule := range discardRules {
			if v, ok := parseSTTIntString(m[rule.Key]); ok && rule.matches(v) {
				return true
			}
		}
	}
	return false
}

func (r parrotDiscardRule) matches(v int) bool {
	for _, rng := range r.Ranges {
		if v >= rng.From && v <= rng.To {
			return true
		}
	}
	return false
}

func parseSTTIntString(raw string) (int, bool) {
	if raw == "" {
		return 0, false
	}
	return parseSTTIntBytes([]byte(raw))
}

func parseSTTIntBytes(raw []byte) (int, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, false
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return v, true
}

func hasSTTMarker(raw, headPat, slashPat []byte) bool {
	return bytes.HasPrefix(raw, headPat) || bytes.Contains(raw, slashPat)
}

func extractSTTFieldBytes(raw, headPat, slashPat []byte) ([]byte, bool) {
	if bytes.HasPrefix(raw, headPat) {
		rest := raw[len(headPat):]
		if end := bytes.IndexByte(rest, '/'); end >= 0 {
			return rest[:end], true
		}
		return rest, true
	}
	if idx := bytes.Index(raw, slashPat); idx >= 0 {
		rest := raw[idx+len(slashPat):]
		if end := bytes.IndexByte(rest, '/'); end >= 0 {
			return rest[:end], true
		}
		return rest, true
	}
	return nil, false
}

func unescapeSTTBytes(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if bytes.IndexByte(raw, '@') < 0 {
		return string(raw)
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '@' && i+1 < len(raw) {
			switch raw[i+1] {
			case 'S':
				b.WriteByte('/')
				i++
				continue
			case 'A':
				b.WriteByte('@')
				i++
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

func mapDouyuColor(code []byte) uint32 {
	if len(code) != 1 {
		return 0
	}
	switch code[0] {
	case '1':
		return 0xff4d4f
	case '2':
		return 0x38bdf8
	case '3':
		return 0x4ade80
	case '4':
		return 0xfb923c
	case '5':
		return 0xc084fc
	case '6':
		return 0xf472b6
	default:
		return 0
	}
}

func normalizeDanmakuText(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= maxDanmakuTextRunes && isCleanSingleSpaceASCIIOrUTF8(trimmed) {
		return trimmed
	}

	var out strings.Builder
	out.Grow(min(len(trimmed), 120))
	inWS := false
	runeCount := 0
	for _, ch := range trimmed {
		if unicode.IsSpace(ch) {
			if runeCount > 0 {
				inWS = true
			}
			continue
		}
		if inWS {
			if runeCount+1 >= maxDanmakuTextRunes {
				break
			}
			out.WriteByte(' ')
			runeCount++
			inWS = false
		}
		out.WriteRune(ch)
		runeCount++
		if runeCount >= maxDanmakuTextRunes {
			break
		}
	}
	return out.String()
}

func isCleanSingleSpaceASCIIOrUTF8(s string) bool {
	prevSpace := false
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return false
		}
		if b == ' ' {
			if prevSpace {
				return false
			}
			prevSpace = true
			continue
		}
		prevSpace = false
		// Non-ASCII whitespace (e.g. NBSP 0xC2 0xA0, ideographic space 0xE3 0x80 0x80) takes the rune slow path.
		if b == 0xc2 || b == 0xe2 || b == 0xe3 {
			return false
		}
	}
	return true
}

func parseSTTObject(raw string) map[string]string {
	out := make(map[string]string)
	if raw == "" {
		return out
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "" {
			continue
		}
		k, v, ok := strings.Cut(seg, "@=")
		if !ok || k == "" {
			continue
		}
		out[unescapeSTTBytes([]byte(k))] = unescapeSTTBytes([]byte(v))
	}
	return out
}

func parseSTTArray(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		out = append(out, unescapeSTTBytes([]byte(seg)))
	}
	return out
}

func parseDouyuPositiveInt(raw string) int {
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return int(n)
}

func parseDouyuTimestamp(raw string, fallback time.Time) time.Time {
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n <= 0 {
		return fallback
	}
	if n < 10_000_000_000 {
		return time.Unix(n, 0)
	}
	return time.UnixMilli(n)
}

func parseDouyuFenToYuan(raw string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || v <= 0 {
		return 0
	}
	return live.NormalizeSuperChatPrice(v / 100.0)
}

func firstNonEmptySTT(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func parseDouyuCommChatSC(raw string, now time.Time, discardRules []parrotDiscardRule) (DanmakuMsg, bool) {
	obj := parseSTTObject(raw)
	nested := parseSTTObject(obj["chatmsg"])
	if shouldDropDouyuChatMaps(discardRules, nested, obj) {
		return DanmakuMsg{}, false
	}
	text := live.NormalizeSuperChatText(firstNonEmptySTT(nested["txt"], nested["content"], obj["txt"], obj["content"]))
	if text == "" {
		return DanmakuMsg{}, false
	}
	user := firstNonEmptySTT(nested["nn"], obj["nn"])
	price := parseDouyuFenToYuan(firstNonEmptySTT(obj["cprice"], obj["price"], nested["cprice"]))
	startAt := parseDouyuTimestamp(obj["now"], now)
	durSec := parseDouyuPositiveInt(obj["cet"])
	if durSec <= 0 {
		durSec = live.DefaultSuperChatDurationSc
	}
	rawID := firstNonEmptySTT(obj["cid"], nested["cid"], obj["id"])
	msgID := ""
	if rawID != "" {
		msgID = "douyu:" + rawID
	}
	return DanmakuMsg{
		ID:          msgID,
		User:        user,
		Text:        "[SC] " + text,
		Color:       superChatColor,
		SuperChat:   true,
		PriceCNY:    price,
		DurationSec: durSec,
		ExpiresAt:   startAt.Add(time.Duration(durSec) * time.Second),
		At:          startAt,
	}, true
}

func appendDouyuVoiceTrltSC(out []DanmakuMsg, raw string, now time.Time) []DanmakuMsg {
	obj := parseSTTObject(raw)
	listRaw := obj["list"]
	if listRaw == "" {
		return out
	}
	var objs []map[string]string
	// A single-level STT object inside list already contains unescaped "@=" key-value pairs;
	// a double-escaped STT array uses "@A=" inside slash-delimited elements instead.
	if strings.Contains(listRaw, "@=") {
		if m := parseSTTObject(listRaw); len(m) > 0 && firstNonEmptySTT(m["content"], m["txt"], m["un"], m["nn"], m["realPrice"], m["price"]) != "" {
			objs = append(objs, m)
		}
	}
	if len(objs) == 0 {
		for _, el := range parseSTTArray(listRaw) {
			if strings.Contains(el, "@=") {
				if m := parseSTTObject(el); len(m) > 0 {
					objs = append(objs, m)
				}
			}
		}
	}

	for _, item := range objs {
		if len(out) >= maxMessagesPerPacket {
			break
		}
		text := live.NormalizeSuperChatText(firstNonEmptySTT(item["content"], item["txt"]))
		if text == "" {
			continue
		}
		user := firstNonEmptySTT(item["un"], item["nn"])
		price := parseDouyuFenToYuan(firstNonEmptySTT(item["realPrice"], item["price"]))
		startAt := parseDouyuTimestamp(item["acptime"], now)
		endAt := parseDouyuTimestamp(item["etime"], time.Time{})
		durSec := live.DefaultSuperChatDurationSc
		if !endAt.IsZero() && endAt.After(startAt) {
			durSec = max(1, int(math.Round(endAt.Sub(startAt).Seconds())))
		} else {
			endAt = startAt.Add(time.Duration(durSec) * time.Second)
		}
		rawID := firstNonEmptySTT(item["id"], item["chatId"], item["cid"])
		msgID := ""
		if rawID != "" {
			msgID = "douyu:vt:" + rawID
		}
		out = append(out, DanmakuMsg{
			ID:          msgID,
			User:        user,
			Text:        "[SC] " + text,
			Color:       superChatColor,
			SuperChat:   true,
			PriceCNY:    price,
			DurationSec: durSec,
			ExpiresAt:   endAt,
			At:          startAt,
		})
	}
	return out
}
