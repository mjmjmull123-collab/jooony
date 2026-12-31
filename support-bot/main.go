// jooony-support-bot — lightweight isolated Telegram support & donate bot
// with a built-in admin control panel. Standard library only.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxFeedbackPer10Min = 5
	rateWindow          = 10 * time.Minute
	maxFeedbackChars    = 3000
	maxUsers            = 5000
	maxReplies          = 1000
	ghCacheTTL          = 10 * time.Minute

	btnIdea   = "💡 ارسال ایده / پیشنهاد"
	btnBug    = "🐞 گزارش باگ / مشکل"
	btnDonate = "☕ حمایت مالی"
	btnGuide  = "🔗 گیت‌هاب و راهنما"
	btnAdmin  = "⚙️ مدیریت ربات"
	btnCancel = "❌ انصراف"

	defaultBEP20 = "0xA4427887465Debc20534641A1F2A035C8141097b"
	defaultTRC20 = "TW12gL7wawPkd41nJUKhyJLLcLQyR3AbS6"
	updateCmd    = "curl -fsSL https://raw.githubusercontent.com/mjmjmull123-collab/jooony/main/panel/update.sh | bash"
	ghLatestURL  = "https://api.github.com/repos/mjmjmull123-collab/jooony/releases/latest"
)

func esc(s string) string { return html.EscapeString(s) }

// ---------- config / state -------------------------------------------------

type ButtonsCfg struct {
	Ideas  bool `json:"ideas"`
	Bugs   bool `json:"bugs"`
	Donate bool `json:"donate"`
	Guide  bool `json:"guide"`
}

type DonateCfg struct {
	USDTBEP20  string `json:"usdt_bep20"`
	USDTTRC20  string `json:"usdt_trc20"`
	CardNumber string `json:"card_number"`
	CardOwner  string `json:"card_owner"`
}

type Config struct {
	Welcome        string     `json:"welcome"`
	GuideText      string     `json:"guide_text"`
	Buttons        ButtonsCfg `json:"buttons"`
	Donate         DonateCfg  `json:"donate"`
	FeedbackPaused bool       `json:"feedback_paused"`
}

func DefaultConfig() Config {
	return Config{
		Welcome:   "سلام 👋\nبه پشتیبانی جووونی خوش آمدید.\n\nاز منوی زیر یکی از گزینه‌ها را انتخاب کنید:\n💡 ایده یا پیشنهاد بفرستید\n🐞 باگ یا مشکل را گزارش کنید\n☕ از پروژه حمایت مالی کنید\n🔗 گیت‌هاب و راهنمای به‌روزرسانی را ببینید",
		GuideText: "🔗 گیت‌هاب پروژه:\nhttps://github.com/mjmjmull123-collab/jooony\n\n🔄 به‌روزرسانی پنل جووونی:\n" + updateCmd,
		Buttons:   ButtonsCfg{Ideas: true, Bugs: true, Donate: true, Guide: true},
		Donate: DonateCfg{
			USDTBEP20: defaultBEP20,
			USDTTRC20: defaultTRC20,
		},
	}
}

type State struct {
	Users  map[string]bool `json:"users"`
	Banned map[string]bool `json:"banned"`
	Ideas  int             `json:"ideas"`
	Bugs   int             `json:"bugs"`
}

type RepliesFile struct {
	Order []string         `json:"order"`
	Map   map[string]int64 `json:"map"`
}

func writeJSONAtomic(path string, v interface{}, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	keepTemp := true
	defer func() {
		if keepTemp {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	keepTemp = false
	_ = os.Chmod(path, perm)
	return nil
}

func loadConfig(path string) (Config, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return DefaultConfig(), true, nil
	}
	if err != nil {
		return Config{}, false, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, false, fmt.Errorf("config.json invalid: %w", err)
	}
	def := DefaultConfig()
	if strings.TrimSpace(c.Welcome) == "" {
		c.Welcome = def.Welcome
	}
	if strings.TrimSpace(c.GuideText) == "" {
		c.GuideText = def.GuideText
	}
	return c, false, nil
}

func loadState(path string) State {
	st := State{Users: map[string]bool{}, Banned: map[string]bool{}}
	data, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	var loaded State
	if json.Unmarshal(data, &loaded) == nil {
		st = loaded
	}
	if st.Users == nil {
		st.Users = map[string]bool{}
	}
	if st.Banned == nil {
		st.Banned = map[string]bool{}
	}
	return st
}

func loadReplies(path string) RepliesFile {
	rep := RepliesFile{Map: map[string]int64{}}
	data, err := os.ReadFile(path)
	if err != nil {
		return rep
	}
	var loaded RepliesFile
	if json.Unmarshal(data, &loaded) == nil {
		rep = loaded
	}
	if rep.Map == nil {
		rep.Map = map[string]int64{}
	}
	if len(rep.Order) == 0 && len(rep.Map) > 0 {
		for k := range rep.Map {
			rep.Order = append(rep.Order, k)
		}
		sort.Strings(rep.Order)
	}
	return rep
}

func parseDotEnv(path string) map[string]string {
	out := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		if k != "" {
			out[k] = v
		}
	}
	return out
}

// ---------- telegram types & API ------------------------------------------

type User struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

type Chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type PhotoSize struct {
	FileID string `json:"file_id"`
}

type Message struct {
	MessageID      int64       `json:"message_id"`
	From           *User       `json:"from"`
	Chat           Chat        `json:"chat"`
	Text           string      `json:"text"`
	Caption        string      `json:"caption"`
	Photo          []PhotoSize `json:"photo"`
	ReplyToMessage *Message    `json:"reply_to_message"`
}

type CallbackQuery struct {
	ID      string   `json:"id"`
	From    *User    `json:"from"`
	Message *Message `json:"message"`
	Data    string   `json:"data"`
}

type Update struct {
	UpdateID      int64          `json:"update_id"`
	Message       *Message       `json:"message"`
	CallbackQuery *CallbackQuery `json:"callback_query"`
}

type inlineButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
	URL          string `json:"url,omitempty"`
}

type inlineKeyboard struct {
	InlineKeyboard [][]inlineButton `json:"inline_keyboard"`
}

type replyKeyboard struct {
	Keyboard       [][]string `json:"keyboard"`
	ResizeKeyboard bool       `json:"resize_keyboard"`
}

type apiClient interface {
	sendMessage(chatID int64, text, parseMode string, markup interface{}) (int64, error)
	sendPhoto(chatID int64, fileID, caption, parseMode string, markup interface{}) (int64, error)
	editMessageText(chatID int64, messageID int64, text, parseMode string, markup interface{}) error
	editMessageReplyMarkup(chatID int64, messageID int64, markup interface{}) error
	answerCallback(callbackID, text string) error
	sendDocument(chatID int64, filePath, caption string) error
}

type tgAPI struct {
	token string
	hc    *http.Client
	base  string
}

func newTGAPI(token string) *tgAPI {
	return &tgAPI{token: token, hc: &http.Client{}, base: "https://api.telegram.org"}
}

func (a *tgAPI) call(ctx context.Context, method string, payload map[string]interface{}, out interface{}) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/bot"+a.token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return errors.New("request build error")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.hc.Do(req)
	if err != nil {
		return errors.New("telegram network error")
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&r); err != nil {
		return fmt.Errorf("telegram decode error (http %d)", resp.StatusCode)
	}
	if !r.OK {
		desc := strings.TrimSpace(r.Description)
		if desc == "" {
			desc = fmt.Sprintf("http %d", resp.StatusCode)
		}
		return fmt.Errorf("telegram: %s", desc)
	}
	if out != nil && len(r.Result) > 0 {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

func (a *tgAPI) sendMessage(chatID int64, text, parseMode string, markup interface{}) (int64, error) {
	p := map[string]interface{}{"chat_id": chatID, "text": text}
	if parseMode != "" {
		p["parse_mode"] = parseMode
	}
	if markup != nil {
		p["reply_markup"] = markup
	}
	var out struct {
		MessageID int64 `json:"message_id"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err := a.call(ctx, "sendMessage", p, &out)
	return out.MessageID, err
}

func (a *tgAPI) sendPhoto(chatID int64, fileID, caption, parseMode string, markup interface{}) (int64, error) {
	p := map[string]interface{}{"chat_id": chatID, "photo": fileID}
	if caption != "" {
		p["caption"] = caption
	}
	if parseMode != "" {
		p["parse_mode"] = parseMode
	}
	if markup != nil {
		p["reply_markup"] = markup
	}
	var out struct {
		MessageID int64 `json:"message_id"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := a.call(ctx, "sendPhoto", p, &out)
	return out.MessageID, err
}

func (a *tgAPI) editMessageText(chatID int64, messageID int64, text, parseMode string, markup interface{}) error {
	p := map[string]interface{}{"chat_id": chatID, "message_id": messageID, "text": text}
	if parseMode != "" {
		p["parse_mode"] = parseMode
	}
	if markup != nil {
		p["reply_markup"] = markup
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return a.call(ctx, "editMessageText", p, nil)
}

func (a *tgAPI) editMessageReplyMarkup(chatID int64, messageID int64, markup interface{}) error {
	p := map[string]interface{}{"chat_id": chatID, "message_id": messageID}
	if markup != nil {
		p["reply_markup"] = markup
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return a.call(ctx, "editMessageReplyMarkup", p, nil)
}

func (a *tgAPI) answerCallback(callbackID, text string) error {
	p := map[string]interface{}{"callback_query_id": callbackID}
	if text != "" {
		p["text"] = text
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return a.call(ctx, "answerCallbackQuery", p, nil)
}

func (a *tgAPI) sendDocument(chatID int64, filePath, caption string) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	if caption != "" {
		_ = mw.WriteField("caption", caption)
	}
	part, err := mw.CreateFormFile("document", filepath.Base(filePath))
	if err != nil {
		return err
	}
	if _, err := part.Write(data); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/bot"+a.token+"/sendDocument", &buf)
	if err != nil {
		return errors.New("request build error")
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := a.hc.Do(req)
	if err != nil {
		return errors.New("telegram network error")
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return fmt.Errorf("telegram decode error (http %d)", resp.StatusCode)
	}
	if !r.OK {
		return fmt.Errorf("telegram: %s", strings.TrimSpace(r.Description))
	}
	return nil
}

func (a *tgAPI) getUpdates(offset int64, timeoutSec int) ([]Update, error) {
	p := map[string]interface{}{
		"offset":          offset,
		"timeout":         timeoutSec,
		"allowed_updates": []string{"message", "callback_query"},
	}
	var ups []Update
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec+15)*time.Second)
	defer cancel()
	err := a.call(ctx, "getUpdates", p, &ups)
	return ups, err
}

// ---------- bot core -------------------------------------------------------

type pendingState struct {
	Kind   string
	Target int64
}

type Bot struct {
	api       apiClient
	dir       string
	adminID   int64
	cfg       Config
	st        State
	rep       RepliesFile
	pending   map[int64]*pendingState
	rate      map[int64][]time.Time
	bcText    string
	now       func() time.Time
	ghCache   string
	ghCacheAt time.Time
	ghFetcher func() string
}

func newBot(api apiClient, dir string, adminID int64, env map[string]string) (*Bot, error) {
	cfgPath := filepath.Join(dir, "config.json")
	cfg, fresh, err := loadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	changed := fresh
	if fresh {
		if v := strings.TrimSpace(env["CARD_NUMBER"]); v != "" {
			cfg.Donate.CardNumber = v
			cfg.Donate.CardOwner = strings.TrimSpace(env["CARD_OWNER"])
		}
	}
	// Fill empty stored texts from defaults (e.g. hand-edited partial config).
	def := DefaultConfig()
	if strings.TrimSpace(cfg.Welcome) == "" {
		cfg.Welcome = def.Welcome
		changed = true
	}
	if strings.TrimSpace(cfg.GuideText) == "" {
		cfg.GuideText = def.GuideText
		changed = true
	}
	if changed {
		if err := writeJSONAtomic(cfgPath, cfg, 0600); err != nil {
			return nil, err
		}
	}
	b := &Bot{
		api:     api,
		dir:     dir,
		adminID: adminID,
		cfg:     cfg,
		st:      loadState(filepath.Join(dir, "state.json")),
		rep:     loadReplies(filepath.Join(dir, "replies.json")),
		pending: map[int64]*pendingState{},
		rate:    map[int64][]time.Time{},
		now:     time.Now,
	}
	b.ghFetcher = b.fetchGitHubTag
	return b, nil
}

func (b *Bot) saveConfig() error {
	return writeJSONAtomic(filepath.Join(b.dir, "config.json"), b.cfg, 0600)
}
func (b *Bot) saveState()   { _ = writeJSONAtomic(filepath.Join(b.dir, "state.json"), b.st, 0600) }
func (b *Bot) saveReplies() { _ = writeJSONAtomic(filepath.Join(b.dir, "replies.json"), b.rep, 0600) }

func uidKey(uid int64) string { return strconv.FormatInt(uid, 10) }

func (u *User) displayName() string {
	if u == nil {
		return "کاربر"
	}
	n := strings.TrimSpace(u.FirstName + " " + u.LastName)
	if n == "" && u.Username != "" {
		n = "@" + u.Username
	}
	if n == "" {
		n = "کاربر"
	}
	return n
}

func (b *Bot) registerUser(uid int64) {
	key := uidKey(uid)
	if _, ok := b.st.Users[key]; ok {
		return
	}
	if len(b.st.Users) >= maxUsers {
		return
	}
	b.st.Users[key] = true
	b.saveState()
}

func (b *Bot) addReply(messageID, uid int64) {
	key := strconv.FormatInt(messageID, 10)
	if b.rep.Map == nil {
		b.rep.Map = map[string]int64{}
	}
	if _, ok := b.rep.Map[key]; !ok {
		b.rep.Order = append(b.rep.Order, key)
	}
	b.rep.Map[key] = uid
	for len(b.rep.Order) > maxReplies {
		old := b.rep.Order[0]
		b.rep.Order = b.rep.Order[1:]
		delete(b.rep.Map, old)
	}
	b.saveReplies()
}

func (b *Bot) allowFeedback(uid int64) bool {
	now := b.now()
	cut := now.Add(-rateWindow)
	kept := b.rate[uid][:0]
	for _, t := range b.rate[uid] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= maxFeedbackPer10Min {
		b.rate[uid] = kept
		return false
	}
	b.rate[uid] = append(kept, now)
	return true
}

func (b *Bot) latestReleaseTag() string {
	if !b.ghCacheAt.IsZero() && b.now().Sub(b.ghCacheAt) < ghCacheTTL {
		return b.ghCache
	}
	tag := ""
	if b.ghFetcher != nil {
		tag = b.ghFetcher()
	}
	b.ghCache = tag
	b.ghCacheAt = b.now()
	return tag
}

func (b *Bot) fetchGitHubTag() string {
	hc := &http.Client{Timeout: 4 * time.Second}
	req, err := http.NewRequest(http.MethodGet, ghLatestURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "jooony-support-bot")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := hc.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var j struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&j); err != nil {
		return ""
	}
	return strings.TrimSpace(j.TagName)
}

// ---------- keyboards & views ---------------------------------------------

func (b *Bot) mainRows(uid int64) [][]string {
	var rows [][]string
	if b.cfg.Buttons.Ideas {
		rows = append(rows, []string{btnIdea})
	}
	if b.cfg.Buttons.Bugs {
		rows = append(rows, []string{btnBug})
	}
	if b.cfg.Buttons.Donate {
		rows = append(rows, []string{btnDonate})
	}
	if b.cfg.Buttons.Guide {
		rows = append(rows, []string{btnGuide})
	}
	if uid == b.adminID {
		rows = append(rows, []string{btnAdmin})
	}
	return rows
}

func (b *Bot) mainKeyboard(uid int64) interface{} {
	rows := b.mainRows(uid)
	if len(rows) == 0 {
		return nil
	}
	return replyKeyboard{Keyboard: rows, ResizeKeyboard: true}
}

func (b *Bot) cancelKeyboard(uid int64) interface{} {
	rows := b.mainRows(uid)
	rows = append(rows, []string{btnCancel})
	return replyKeyboard{Keyboard: rows, ResizeKeyboard: true}
}

func cancelInline() inlineKeyboard {
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{{{Text: "❌ انصراف", CallbackData: "cancel"}}}}
}

func (b *Bot) send(chatID int64, text string, markup interface{}) {
	if _, err := b.api.sendMessage(chatID, text, "HTML", markup); err != nil {
		log.Printf("sendMessage failed: %v", err)
	}
}

func (b *Bot) sendPlain(chatID int64, text string, markup interface{}) {
	if _, err := b.api.sendMessage(chatID, text, "", markup); err != nil {
		log.Printf("sendMessage failed: %v", err)
	}
}

func (b *Bot) feedbackMarkup(uid int64) inlineKeyboard {
	key := uidKey(uid)
	banText := "🚫 مسدود کردن"
	banCB := "ban:" + key
	if b.st.Banned[key] {
		banText = "✅ رفع مسدودیت"
		banCB = "unban:" + key
	}
	return inlineKeyboard{InlineKeyboard: [][]inlineButton{{
		{Text: "↩️ پاسخ به کاربر", CallbackData: "reply:" + key},
		{Text: banText, CallbackData: banCB},
	}}}
}

func (b *Bot) donateText() string {
	d := b.cfg.Donate
	var sb strings.Builder
	sb.WriteString("☕ <b>حمایت مالی</b>\nاگر دوست دارید به ادامهٔ پروژهٔ جووونی کمک کنید، از یکی از راه‌های زیر استفاده کنید 🙏\n")
	any := false
	if v := strings.TrimSpace(d.USDTBEP20); v != "" {
		any = true
		sb.WriteString("\n🪙 <b>USDT (BEP20 / BNB Smart Chain):</b>\n<code>" + esc(v) + "</code>\n")
	}
	if v := strings.TrimSpace(d.USDTTRC20); v != "" {
		any = true
		sb.WriteString("\n🪙 <b>USDT (TRC20 / Tron):</b>\n<code>" + esc(v) + "</code>\n")
	}
	if v := strings.TrimSpace(d.CardNumber); v != "" {
		any = true
		sb.WriteString("\n💳 <b>کارت به کارت:</b>\n<code>" + esc(v) + "</code>\n")
		if owner := strings.TrimSpace(d.CardOwner); owner != "" {
			sb.WriteString("به نام: " + esc(owner) + "\n")
		}
	}
	if !any {
		sb.WriteString("\nراه‌های پرداخت هنوز تنظیم نشده‌اند.")
	}
	return sb.String()
}

func (b *Bot) guideText() string {
	txt := esc(b.cfg.GuideText)
	if tag := b.latestReleaseTag(); tag != "" {
		txt += "\n\n📦 آخرین نسخهٔ منتشرشده: <code>" + esc(tag) + "</code>"
	}
	return txt
}

func (b *Bot) adminMenuView() (string, inlineKeyboard) {
	status := "باز"
	if b.cfg.FeedbackPaused {
		status = "بسته"
	}
	text := "⚙️ <b>پنل مدیریت جووونی</b>\nیکی از گزینه‌ها را انتخاب کنید:"
	kb := inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "🔘 کنترل دکمه‌ها (روشن/خاموش)", CallbackData: "admin:buttons"}},
		{{Text: "💰 تغییر اطلاعات دونیت", CallbackData: "admin:donate"}},
		{{Text: "✏️ ویرایش پیام‌ها", CallbackData: "admin:texts"}},
		{{Text: "⏸ وضعیت دریافت پیام: " + status, CallbackData: "admin:pause"}},
		{{Text: "📣 پیام همگانی", CallbackData: "admin:broadcast"}},
		{{Text: "🚫 مدیریت مسدودشدگان", CallbackData: "admin:banned"}},
		{{Text: "📊 آمار کوتاه", CallbackData: "admin:stats"}},
		{{Text: "📥 بکاپ تنظیمات", CallbackData: "admin:backup"}},
	}}
	return text, kb
}

func (b *Bot) buttonsView() (string, inlineKeyboard) {
	label := func(name string, on bool) string {
		if on {
			return "✅ " + name
		}
		return "❌ " + name
	}
	text := "🔘 <b>کنترل دکمه‌های منوی کاربر</b>\nروی هر دکمه بزنید تا روشن/خاموش شود؛ تغییر بلافاصله ذخیره می‌شود."
	kb := inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: label("ایده / پیشنهاد", b.cfg.Buttons.Ideas), CallbackData: "toggle:idea"}},
		{{Text: label("گزارش باگ / مشکل", b.cfg.Buttons.Bugs), CallbackData: "toggle:bug"}},
		{{Text: label("حمایت مالی", b.cfg.Buttons.Donate), CallbackData: "toggle:donate"}},
		{{Text: label("گیت‌هاب و راهنما", b.cfg.Buttons.Guide), CallbackData: "toggle:guide"}},
		{{Text: "🔙 بازگشت به مدیریت", CallbackData: "admin:menu"}},
	}}
	return text, kb
}

func (b *Bot) donateAdminView() (string, inlineKeyboard) {
	d := b.cfg.Donate
	val := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return "<i>خالی</i>"
		}
		return "<code>" + esc(s) + "</code>"
	}
	cardStatus := val(d.CardNumber)
	if strings.TrimSpace(d.CardNumber) == "" {
		cardStatus = "<i>خالی (در منوی کاربر مخفی است)</i>"
	}
	text := "💰 <b>اطلاعات دونیت فعلی</b>\n\n" +
		"USDT (BEP20): " + val(d.USDTBEP20) + "\n" +
		"USDT (TRC20): " + val(d.USDTTRC20) + "\n" +
		"شماره کارت: " + cardStatus + "\n" +
		"نام صاحب کارت: " + val(d.CardOwner)
	kb := inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "✏️ ویرایش USDT (BEP20)", CallbackData: "ad:set:bep20"}},
		{{Text: "✏️ ویرایش USDT (TRC20)", CallbackData: "ad:set:trc20"}},
		{{Text: "✏️ ویرایش شماره کارت", CallbackData: "ad:set:card"}},
		{{Text: "✏️ ویرایش نام صاحب کارت", CallbackData: "ad:set:owner"}},
		{{Text: "🗑 حذف شماره کارت", CallbackData: "ad:clear_card"}},
		{{Text: "🔙 بازگشت به مدیریت", CallbackData: "admin:menu"}},
	}}
	return text, kb
}

func (b *Bot) textsAdminView() (string, inlineKeyboard) {
	preview := func(s string) string {
		r := []rune(s)
		if len(r) > 250 {
			r = append(r[:250], '…')
		}
		return esc(string(r))
	}
	text := "✏️ <b>ویرایش پیام‌ها</b>\n\n<b>پیام خوش‌آمد (/start):</b>\n" + preview(b.cfg.Welcome) +
		"\n\n<b>متن گیت‌هاب و راهنما:</b>\n" + preview(b.cfg.GuideText)
	kb := inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: "✏️ ویرایش پیام خوش‌آمد", CallbackData: "ad:edit:welcome"}},
		{{Text: "✏️ ویرایش متن گیت‌هاب و راهنما", CallbackData: "ad:edit:guide"}},
		{{Text: "🔙 بازگشت به مدیریت", CallbackData: "admin:menu"}},
	}}
	return text, kb
}

func (b *Bot) pauseView() (string, inlineKeyboard) {
	status := "باز ✅"
	next := "⏸ بستن دریافت پیام‌ها"
	text := "⏸ <b>وضعیت دریافت پیام‌ها</b>\nاکنون: <b>" + status + "</b>"
	if b.cfg.FeedbackPaused {
		status = "بسته ⏸"
		next = "▶️ باز کردن دریافت پیام‌ها"
		text = "⏸ <b>وضعیت دریافت پیام‌ها</b>\nاکنون: <b>" + status + "</b>\nکاربران فعلاً نمی‌توانند ایده یا باگ بفرستند."
	}
	kb := inlineKeyboard{InlineKeyboard: [][]inlineButton{
		{{Text: next, CallbackData: "admin:pause"}},
		{{Text: "🔙 بازگشت به مدیریت", CallbackData: "admin:menu"}},
	}}
	return text, kb
}

func (b *Bot) bannedIDs() []string {
	var ids []string
	for k, v := range b.st.Banned {
		if v {
			ids = append(ids, k)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		a, _ := strconv.ParseInt(ids[i], 10, 64)
		c, _ := strconv.ParseInt(ids[j], 10, 64)
		return a < c
	})
	return ids
}

func (b *Bot) bannedView() (string, inlineKeyboard) {
	ids := b.bannedIDs()
	var sb strings.Builder
	sb.WriteString("🚫 <b>مدیریت مسدودشدگان</b>\n")
	if len(ids) == 0 {
		sb.WriteString("\nلیست مسدودشدگان خالی است.")
	} else {
		sb.WriteString("\nکاربران مسدودشده (" + strconv.Itoa(len(ids)) + "):\n")
		for _, id := range ids {
			sb.WriteString("• <code>" + esc(id) + "</code>\n")
		}
		sb.WriteString("\nبرای رفع مسدودیت روی دکمه بزنید یا آی‌دی عددی کاربر را ارسال کنید.")
	}
	var rows [][]inlineButton
	for i, id := range ids {
		if i >= 40 {
			rows = append(rows, []inlineButton{{Text: "… " + strconv.Itoa(len(ids)-40) + " مورد دیگر (با آی‌دی رفع کنید)", CallbackData: "noop"}})
			break
		}
		rows = append(rows, []inlineButton{{Text: "✅ رفع مسدودیت " + id, CallbackData: "unban:" + id}})
	}
	rows = append(rows, []inlineButton{{Text: "❌ انصراف", CallbackData: "cancel"}, {Text: "🔙 بازگشت به مدیریت", CallbackData: "admin:menu"}})
	return sb.String(), inlineKeyboard{InlineKeyboard: rows}
}

func (b *Bot) statsView() (string, inlineKeyboard) {
	total := b.st.Ideas + b.st.Bugs
	pause := "باز"
	if b.cfg.FeedbackPaused {
		pause = "بسته"
	}
	text := "📊 <b>آمار کوتاه ربات</b>\n\n" +
		"👥 کاربران یکتا: <b>" + strconv.Itoa(len(b.st.Users)) + "</b>\n" +
		"🚫 مسدودشده‌ها: <b>" + strconv.Itoa(len(b.bannedIDs())) + "</b>\n" +
		"💡 ایده‌ها: <b>" + strconv.Itoa(b.st.Ideas) + "</b>\n" +
		"🐞 باگ‌ها: <b>" + strconv.Itoa(b.st.Bugs) + "</b>\n" +
		"📥 کل پیام‌های دریافتی: <b>" + strconv.Itoa(total) + "</b>\n" +
		"⏸ وضعیت دریافت پیام: <b>" + pause + "</b>"
	kb := inlineKeyboard{InlineKeyboard: [][]inlineButton{{{Text: "🔙 بازگشت به مدیریت", CallbackData: "admin:menu"}}}}
	return text, kb
}

// ---------- message handling ----------------------------------------------

func isCmd(text, cmd string) bool {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, cmd) {
		return false
	}
	rest := t[len(cmd):]
	return rest == "" || strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, "@")
}

func (b *Bot) handleUpdate(u Update) {
	if u.CallbackQuery != nil {
		b.handleCallback(u.CallbackQuery)
		return
	}
	if u.Message != nil {
		b.handleMessage(u.Message)
	}
}

func isMainButton(text string) bool {
	switch text {
	case btnIdea, btnBug, btnDonate, btnGuide, btnAdmin:
		return true
	}
	return false
}

func (b *Bot) handleMessage(m *Message) {
	if m.From == nil || m.Chat.Type != "private" {
		return
	}
	uid := m.From.ID
	if uid != b.adminID {
		b.registerUser(uid)
	}
	text := strings.TrimSpace(m.Text)
	if text == "" && strings.TrimSpace(m.Caption) != "" {
		text = strings.TrimSpace(m.Caption)
	}

	if isCmd(text, "/start") {
		delete(b.pending, uid)
		b.send(uid, esc(b.cfg.Welcome), b.mainKeyboard(uid))
		return
	}
	if isCmd(text, "/admin") {
		if uid != b.adminID {
			b.sendPlain(uid, "⛔️ دسترسی ندارید.", nil)
			return
		}
		delete(b.pending, b.adminID)
		t, kb := b.adminMenuView()
		b.send(uid, t, kb)
		return
	}
	if isCmd(text, "/cancel") || text == btnCancel {
		if _, ok := b.pending[uid]; ok {
			delete(b.pending, uid)
			if uid == b.adminID {
				b.bcText = ""
				b.sendPlain(uid, "❌ عملیات لغو شد.", nil)
				t, kb := b.adminMenuView()
				b.send(uid, t, kb)
			} else {
				b.sendPlain(uid, "❌ عملیات لغو شد.", b.mainKeyboard(uid))
			}
			return
		}
		if uid != b.adminID {
			b.sendPlain(uid, "برای شروع /start را بزنید.", b.mainKeyboard(uid))
		} else {
			b.sendPlain(uid, "چیزی برای لغو نبود.", nil)
		}
		return
	}

	if uid == b.adminID {
		// Native swipe-reply on a forwarded feedback always wins, even while a
		// text prompt is open, so a reply can never be swallowed as broadcast/config.
		if m.ReplyToMessage != nil {
			if target, ok := b.rep.Map[strconv.FormatInt(m.ReplyToMessage.MessageID, 10)]; ok {
				delete(b.pending, uid)
				b.deliverAdminReply(target, m)
				return
			}
		}
		if p := b.pending[uid]; p != nil {
			if isMainButton(text) {
				delete(b.pending, uid)
			} else {
				b.handleAdminPendingInput(m, p)
				return
			}
		}
	}

	if p := b.pending[uid]; p != nil && (p.Kind == "idea" || p.Kind == "bug") {
		if isMainButton(text) {
			delete(b.pending, uid)
		} else {
			b.handleFeedbackInput(m, p)
			return
		}
	}

	switch text {
	case btnIdea:
		b.startFeedback(uid, "idea")
	case btnBug:
		b.startFeedback(uid, "bug")
	case btnDonate:
		if !b.cfg.Buttons.Donate {
			b.sendPlain(uid, "این بخش در حال حاضر غیرفعال است.", b.mainKeyboard(uid))
			return
		}
		b.send(uid, b.donateText(), b.mainKeyboard(uid))
	case btnGuide:
		if !b.cfg.Buttons.Guide {
			b.sendPlain(uid, "این بخش در حال حاضر غیرفعال است.", b.mainKeyboard(uid))
			return
		}
		b.send(uid, b.guideText(), b.mainKeyboard(uid))
	case btnAdmin:
		if uid != b.adminID {
			b.sendPlain(uid, "⛔️ دسترسی ندارید.", b.mainKeyboard(uid))
			return
		}
		t, kb := b.adminMenuView()
		b.send(uid, t, kb)
	default:
		b.sendPlain(uid, "برای استفاده از منو، /start را بزنید.", b.mainKeyboard(uid))
	}
}

func (b *Bot) startFeedback(uid int64, kind string) {
	key := uidKey(uid)
	if kind == "idea" && !b.cfg.Buttons.Ideas {
		b.sendPlain(uid, "این بخش در حال حاضر غیرفعال است.", b.mainKeyboard(uid))
		return
	}
	if kind == "bug" && !b.cfg.Buttons.Bugs {
		b.sendPlain(uid, "این بخش در حال حاضر غیرفعال است.", b.mainKeyboard(uid))
		return
	}
	if b.st.Banned[key] {
		b.sendPlain(uid, "🚫 حساب شما از ارسال پیام به پشتیبانی مسدود شده است.", b.mainKeyboard(uid))
		return
	}
	if b.cfg.FeedbackPaused {
		b.sendPlain(uid, "⏸ دریافت پیام‌ها موقتاً متوقف شده است. لطفاً بعداً دوباره تلاش کنید.", b.mainKeyboard(uid))
		return
	}
	b.pending[uid] = &pendingState{Kind: kind}
	prompt := "💡 لطفاً ایده یا پیشنهاد خود را بنویسید (می‌توانید عکس با توضیح هم بفرستید):"
	if kind == "bug" {
		prompt = "🐞 لطفاً باگ یا مشکل را با جزئیات بنویسید (می‌توانید عکس با توضیح هم بفرستید):"
	}
	b.sendPlain(uid, prompt+"\n\nبرای انصراف روی «❌ انصراف» بزنید.", b.cancelKeyboard(uid))
}

func (b *Bot) handleFeedbackInput(m *Message, p *pendingState) {
	uid := m.From.ID
	key := uidKey(uid)
	if b.st.Banned[key] {
		delete(b.pending, uid)
		b.sendPlain(uid, "🚫 حساب شما از ارسال پیام به پشتیبانی مسدود شده است.", b.mainKeyboard(uid))
		return
	}
	if b.cfg.FeedbackPaused {
		delete(b.pending, uid)
		b.sendPlain(uid, "⏸ دریافت پیام‌ها موقتاً متوقف شده است. لطفاً بعداً دوباره تلاش کنید.", b.mainKeyboard(uid))
		return
	}
	isPhoto := len(m.Photo) > 0
	text := strings.TrimSpace(m.Text)
	if isPhoto {
		text = strings.TrimSpace(m.Caption)
	}
	if !isPhoto && text == "" {
		b.sendPlain(uid, "لطفاً پیام متنی بفرستید.", b.cancelKeyboard(uid))
		return
	}
	if utf8.RuneCountInString(text) > maxFeedbackChars {
		b.sendPlain(uid, "✂️ متن پیام طولانی‌تر از ۳۰۰۰ کاراکتر است. لطفاً کوتاه‌تر بفرستید.", b.cancelKeyboard(uid))
		return
	}
	if !b.allowFeedback(uid) {
		delete(b.pending, uid)
		b.sendPlain(uid, "⚠️ تعداد پیام‌های شما زیاد بود. لطفاً ۱۰ دقیقهٔ دیگر دوباره تلاش کنید.", b.mainKeyboard(uid))
		return
	}
	catLabel, catTag := "💡 ایده / پیشنهاد", "#idea"
	if p.Kind == "bug" {
		catLabel, catTag = "🐞 گزارش باگ / مشکل", "#bug"
	}
	header := "🗂 دسته: " + catLabel + " " + catTag + "\n" +
		"👤 فرستنده: " + esc(m.From.displayName())
	if m.From.Username != "" {
		header += " (@" + esc(m.From.Username) + ")"
	}
	header += "\n🆔 آی‌دی: <code>" + key + "</code>\n➖➖➖➖➖\n"
	body := esc(text)
	markup := b.feedbackMarkup(uid)
	var mid int64
	var err error
	if isPhoto {
		fid := m.Photo[len(m.Photo)-1].FileID
		capText := truncateRunes(header+body, 1024)
		mid, err = b.api.sendPhoto(b.adminID, fid, capText, "HTML", markup)
	} else {
		mid, err = b.api.sendMessage(b.adminID, header+body, "HTML", markup)
	}
	if err != nil {
		log.Printf("forward feedback failed: %v", err)
		b.sendPlain(uid, "❌ ارسال پیام با خطا مواجه شد؛ لطفاً بعداً تلاش کنید.", b.mainKeyboard(uid))
		return
	}
	delete(b.pending, uid)
	if p.Kind == "bug" {
		b.st.Bugs++
	} else {
		b.st.Ideas++
	}
	b.saveState()
	b.addReply(mid, uid)
	b.sendPlain(uid, "✅ پیام شما دریافت شد. پاسخ از طریق همین ربات برای شما ارسال می‌شود.", b.mainKeyboard(uid))
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}

func (b *Bot) deliverAdminReply(target int64, m *Message) {
	text := strings.TrimSpace(m.Text)
	if text == "" {
		text = strings.TrimSpace(m.Caption)
	}
	if text == "" {
		b.sendPlain(b.adminID, "لطفاً متن پاسخ را بنویسید.", nil)
		return
	}
	body := "📩 <b>پاسخ پشتیبانی:</b>\n" + esc(text)
	markup := b.mainKeyboard(target)
	var err error
	if len(m.Photo) > 0 {
		_, err = b.api.sendPhoto(target, m.Photo[len(m.Photo)-1].FileID, "📩 <b>پاسخ پشتیبانی:</b>\n"+esc(truncateRunes(text, 900)), "HTML", markup)
	} else {
		_, err = b.api.sendMessage(target, body, "HTML", markup)
	}
	if err != nil {
		b.sendPlain(b.adminID, "❌ ارسال پاسخ ناموفق بود: "+err.Error(), nil)
		return
	}
	b.sendPlain(b.adminID, "✅ پاسخ برای کاربر "+uidKey(target)+" ارسال شد.", nil)
}

// ---------- admin input states --------------------------------------------

func (b *Bot) handleAdminPendingInput(m *Message, p *pendingState) {
	uid := m.From.ID
	text := strings.TrimSpace(m.Text)
	if text == "" {
		text = strings.TrimSpace(m.Caption)
	}
	switch p.Kind {
	case "reply":
		if text == "" {
			b.send(uid, "لطفاً متن پاسخ را بنویسید.", cancelInline())
			return
		}
		if utf8.RuneCountInString(text) > 3500 {
			b.send(uid, "متن خیلی طولانی است.", cancelInline())
			return
		}
		target := p.Target
		_, err := b.api.sendMessage(target, "📩 <b>پاسخ پشتیبانی:</b>\n"+esc(text), "HTML", b.mainKeyboard(target))
		delete(b.pending, uid)
		if err != nil {
			b.sendPlain(uid, "❌ ارسال پاسخ ناموفق بود: "+err.Error(), nil)
			b.showAdminMenu(uid)
			return
		}
		b.send(uid, "✅ پاسخ برای کاربر <code>"+uidKey(target)+"</code> ارسال شد.", nil)
		b.showAdminMenu(uid)
	case "donate_bep20", "donate_trc20", "donate_card", "donate_owner":
		b.handleDonateInput(uid, p.Kind, text)
	case "edit_welcome":
		if text == "" {
			b.send(uid, "متن نمی‌تواند خالی باشد.", cancelInline())
			return
		}
		if utf8.RuneCountInString(text) > 3500 {
			b.send(uid, "متن خیلی طولانی است (حداکثر ۳۵۰۰ کاراکتر).", cancelInline())
			return
		}
		b.cfg.Welcome = text
		if err := b.saveConfig(); err != nil {
			b.sendPlain(uid, "❌ ذخیره ناموفق بود.", nil)
			return
		}
		delete(b.pending, uid)
		b.send(uid, "✅ پیام خوش‌آمد به‌روزرسانی شد.", nil)
		b.showAdminMenu(uid)
	case "edit_guide":
		if text == "" {
			b.send(uid, "متن نمی‌تواند خالی باشد.", cancelInline())
			return
		}
		if utf8.RuneCountInString(text) > 3500 {
			b.send(uid, "متن خیلی طولانی است (حداکثر ۳۵۰۰ کاراکتر).", cancelInline())
			return
		}
		b.cfg.GuideText = text
		if err := b.saveConfig(); err != nil {
			b.sendPlain(uid, "❌ ذخیره ناموفق بود.", nil)
			return
		}
		delete(b.pending, uid)
		b.send(uid, "✅ متن گیت‌هاب و راهنما به‌روزرسانی شد.", nil)
		b.showAdminMenu(uid)
	case "broadcast":
		if text == "" {
			b.sendPlain(uid, "متن پیام نمی‌تواند خالی باشد.", cancelInline())
			return
		}
		if utf8.RuneCountInString(text) > 4000 {
			b.sendPlain(uid, "متن خیلی طولانی است.", cancelInline())
			return
		}
		delete(b.pending, uid)
		b.bcText = text
		eligible := b.eligibleRecipients()
		confirm := "📣 ارسال پیام همگانی به " + strconv.Itoa(eligible) + " کاربر؟\n\nمتن:\n" + esc(text)
		kb := inlineKeyboard{InlineKeyboard: [][]inlineButton{{
			{Text: "✅ تایید و ارسال", CallbackData: "bc:yes"},
			{Text: "❌ انصراف", CallbackData: "bc:no"},
		}}}
		b.send(uid, confirm, kb)
	case "unban_id":
		id, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil || id <= 0 {
			b.sendPlain(uid, "آی‌دی معتبر نیست. یک آی‌دی عددی بفرستید یا ❌ انصراف را بزنید.", cancelInline())
			return
		}
		key := uidKey(id)
		if !b.st.Banned[key] {
			delete(b.pending, uid)
			b.sendPlain(uid, "این کاربر در لیست مسدودشدگان نبود.", nil)
			b.showAdminMenu(uid)
			return
		}
		delete(b.st.Banned, key)
		b.saveState()
		delete(b.pending, uid)
		b.sendPlain(uid, "✅ کاربر "+key+" از مسدودیت خارج شد.", nil)
		b.showAdminMenu(uid)
	}
}

func (b *Bot) handleDonateInput(uid int64, kind, text string) {
	fail := func(msg string) {
		b.sendPlain(uid, msg+" برای لغو ❌ انصراف را بزنید.", cancelInline())
	}
	switch kind {
	case "donate_bep20", "donate_trc20":
		if len(text) < 10 || len(text) > 128 || strings.ContainsAny(text, " \t\n") {
			fail("آدرس نامعتبر است.")
			return
		}
		if kind == "donate_bep20" {
			b.cfg.Donate.USDTBEP20 = text
		} else {
			b.cfg.Donate.USDTTRC20 = text
		}
	case "donate_card":
		norm := strings.NewReplacer(" ", "", "-", "", "–", "").Replace(text)
		if len(norm) < 12 || len(norm) > 20 {
			fail("شماره کارت باید بین ۱۲ تا ۲۰ رقم باشد.")
			return
		}
		for _, r := range norm {
			if r < '0' || r > '9' {
				fail("شماره کارت فقط باید رقم باشد.")
				return
			}
		}
		b.cfg.Donate.CardNumber = norm
	case "donate_owner":
		if text == "" || utf8.RuneCountInString(text) > 80 {
			fail("نام صاحب کارت نامعتبر است.")
			return
		}
		b.cfg.Donate.CardOwner = text
	}
	if err := b.saveConfig(); err != nil {
		b.sendPlain(uid, "❌ ذخیره تنظیمات ناموفق بود.", nil)
		return
	}
	delete(b.pending, uid)
	b.sendPlain(uid, "✅ اطلاعات دونیت ذخیره شد.", nil)
	t, kb := b.donateAdminView()
	b.send(uid, t, kb)
}

func (b *Bot) showAdminMenu(uid int64) {
	t, kb := b.adminMenuView()
	b.send(uid, t, kb)
}

func (b *Bot) eligibleRecipients() int {
	n := 0
	for key := range b.st.Users {
		if b.st.Banned[key] {
			continue
		}
		n++
	}
	return n
}

// ---------- callbacks ------------------------------------------------------

func (b *Bot) editView(cq *CallbackQuery, text string, markup interface{}) {
	if cq.Message == nil {
		b.send(b.adminID, text, markup)
		return
	}
	if err := b.api.editMessageText(cq.Message.Chat.ID, cq.Message.MessageID, text, "HTML", markup); err != nil {
		// "message is not modified" and photo captions are harmless; ignore.
	}
}

func (b *Bot) handleCallback(cq *CallbackQuery) {
	if cq.From == nil || cq.From.ID != b.adminID {
		_ = b.api.answerCallback(cq.ID, "⛔️ دسترسی ندارید.")
		return
	}
	// Any inline choice ends a pending text prompt.
	delete(b.pending, b.adminID)
	data := cq.Data
	answer := func(s string) { _ = b.api.answerCallback(cq.ID, s) }
	if data == "cancel" {
		b.bcText = ""
		b.editView(cq, "❌ عملیات لغو شد.", nil)
		answer("لغو شد")
		return
	}
	if data == "noop" {
		answer("")
		return
	}
	if strings.HasPrefix(data, "toggle:") {
		which := strings.TrimPrefix(data, "toggle:")
		switch which {
		case "idea":
			b.cfg.Buttons.Ideas = !b.cfg.Buttons.Ideas
		case "bug":
			b.cfg.Buttons.Bugs = !b.cfg.Buttons.Bugs
		case "donate":
			b.cfg.Buttons.Donate = !b.cfg.Buttons.Donate
		case "guide":
			b.cfg.Buttons.Guide = !b.cfg.Buttons.Guide
		default:
			answer("نامشخص")
			return
		}
		_ = b.saveConfig()
		t, kb := b.buttonsView()
		b.editView(cq, t, kb)
		answer("ذخیره شد")
		return
	}
	if strings.HasPrefix(data, "ad:set:") {
		which := strings.TrimPrefix(data, "ad:set:")
		prompt := ""
		switch which {
		case "bep20":
			b.pending[b.adminID] = &pendingState{Kind: "donate_bep20"}
			prompt = "آدرس جدید USDT (BEP20) را ارسال کنید:"
		case "trc20":
			b.pending[b.adminID] = &pendingState{Kind: "donate_trc20"}
			prompt = "آدرس جدید USDT (TRC20) را ارسال کنید:"
		case "card":
			b.pending[b.adminID] = &pendingState{Kind: "donate_card"}
			prompt = "شماره کارت جدید را ارسال کنید (فقط رقم):"
		case "owner":
			b.pending[b.adminID] = &pendingState{Kind: "donate_owner"}
			prompt = "نام صاحب کارت را ارسال کنید:"
		default:
			answer("نامشخص")
			return
		}
		b.send(b.adminID, esc(prompt), cancelInline())
		answer("")
		return
	}
	if strings.HasPrefix(data, "ad:edit:") {
		which := strings.TrimPrefix(data, "ad:edit:")
		prompt := ""
		switch which {
		case "welcome":
			b.pending[b.adminID] = &pendingState{Kind: "edit_welcome"}
			prompt = "متن جدید پیام خوش‌آمد (/start) را ارسال کنید:"
		case "guide":
			b.pending[b.adminID] = &pendingState{Kind: "edit_guide"}
			prompt = "متن جدید گیت‌هاب و راهنما را ارسال کنید:"
		default:
			answer("نامشخص")
			return
		}
		b.send(b.adminID, esc(prompt), cancelInline())
		answer("")
		return
	}
	if strings.HasPrefix(data, "reply:") {
		id, err := strconv.ParseInt(strings.TrimPrefix(data, "reply:"), 10, 64)
		if err != nil || id <= 0 {
			answer("آی‌دی نامعتبر")
			return
		}
		b.pending[b.adminID] = &pendingState{Kind: "reply", Target: id}
		b.send(b.adminID, "✍️ پاسخ خود به کاربر <code>"+uidKey(id)+"</code> را بنویسید:", cancelInline())
		answer("")
		return
	}
	if strings.HasPrefix(data, "ban:") || strings.HasPrefix(data, "unban:") {
		isUnban := strings.HasPrefix(data, "unban:")
		idStr := strings.TrimPrefix(strings.TrimPrefix(data, "ban:"), "unban:")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			answer("آی‌دی نامعتبر")
			return
		}
		if id == b.adminID {
			answer("ادمین قابل مسدود شدن نیست")
			return
		}
		key := uidKey(id)
		if isUnban {
			delete(b.st.Banned, key)
			answer("✅ رفع مسدودیت شد")
		} else {
			// Toggle so a stale "🚫 مسدود کردن" button also un-bans.
			if b.st.Banned[key] {
				delete(b.st.Banned, key)
				answer("✅ رفع مسدودیت شد")
			} else {
				b.st.Banned[key] = true
				answer("🚫 مسدود شد")
			}
		}
		b.saveState()
		if cq.Message != nil {
			txt := cq.Message.Text
			if txt == "" {
				txt = cq.Message.Caption
			}
			if strings.Contains(txt, "🗂 دسته:") {
				_ = b.api.editMessageReplyMarkup(cq.Message.Chat.ID, cq.Message.MessageID, b.feedbackMarkup(id))
			} else {
				// Came from the banned-users list view: re-render it.
				t, kb := b.bannedView()
				b.editView(cq, t, kb)
				if len(b.bannedIDs()) > 0 {
					b.pending[b.adminID] = &pendingState{Kind: "unban_id"}
				}
			}
		}
		return
	}
	if data == "bc:yes" {
		text := b.bcText
		b.bcText = ""
		if text == "" {
			b.editView(cq, "❌ پیام همگانی منقضی شده است.", nil)
			answer("منقضی شده")
			return
		}
		sent, failed, skipped := b.doBroadcast(text)
		b.editView(cq, "📣 <b>نتیجهٔ ارسال همگانی</b>\n\n✅ ارسال موفق: <b>"+strconv.Itoa(sent)+"</b>\n❌ ناموفق: <b>"+strconv.Itoa(failed)+"</b>\n🚫 رد شده (مسدود): <b>"+strconv.Itoa(skipped)+"</b>", nil)
		answer("ارسال شد")
		return
	}
	if data == "bc:no" {
		b.bcText = ""
		b.editView(cq, "❌ ارسال همگانی لغو شد.", nil)
		answer("لغو شد")
		return
	}
	switch data {
	case "admin:menu":
		t, kb := b.adminMenuView()
		b.editView(cq, t, kb)
		answer("")
	case "admin:buttons":
		t, kb := b.buttonsView()
		b.editView(cq, t, kb)
		answer("")
	case "admin:donate":
		t, kb := b.donateAdminView()
		b.editView(cq, t, kb)
		answer("")
	case "ad:clear_card":
		b.cfg.Donate.CardNumber = ""
		b.cfg.Donate.CardOwner = ""
		_ = b.saveConfig()
		t, kb := b.donateAdminView()
		b.editView(cq, t, kb)
		answer("شماره کارت حذف شد")
	case "admin:texts":
		t, kb := b.textsAdminView()
		b.editView(cq, t, kb)
		answer("")
	case "admin:pause":
		b.cfg.FeedbackPaused = !b.cfg.FeedbackPaused
		_ = b.saveConfig()
		t, kb := b.pauseView()
		b.editView(cq, t, kb)
		if b.cfg.FeedbackPaused {
			answer("دریافت پیام‌ها بسته شد")
		} else {
			answer("دریافت پیام‌ها باز شد")
		}
	case "admin:broadcast":
		b.pending[b.adminID] = &pendingState{Kind: "broadcast"}
		b.send(b.adminID, "📣 متن پیام همگانی را ارسال کنید:", cancelInline())
		answer("")
	case "admin:banned":
		t, kb := b.bannedView()
		b.editView(cq, t, kb)
		if len(b.bannedIDs()) > 0 {
			b.pending[b.adminID] = &pendingState{Kind: "unban_id"}
		}
		answer("")
	case "admin:stats":
		t, kb := b.statsView()
		b.editView(cq, t, kb)
		answer("")
	case "admin:backup":
		// Only config.json is ever sent — never .env, BOT_TOKEN or ADMIN_CHAT_ID.
		path := filepath.Join(b.dir, "config.json")
		if err := b.api.sendDocument(b.adminID, path, "📥 بکاپ تنظیمات (config.json)"); err != nil {
			answer("خطا در ارسال بکاپ")
			return
		}
		answer("بکاپ ارسال شد")
	default:
		answer("نامشخص")
	}
}

func (b *Bot) doBroadcast(text string) (sent, failed, skipped int) {
	escaped := esc(text)
	keys := make([]string, 0, len(b.st.Users))
	for k := range b.st.Users {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if b.st.Banned[key] {
			skipped++
			continue
		}
		id, err := strconv.ParseInt(key, 10, 64)
		if err != nil {
			continue
		}
		if _, err := b.api.sendMessage(id, escaped, "HTML", b.mainKeyboard(id)); err != nil {
			failed++
		} else {
			sent++
		}
	}
	return
}

// ---------- main -----------------------------------------------------------

func main() {
	dirFlag := flag.String("dir", "/opt/jooony-support-bot", "runtime directory holding config.json, state.json, replies.json and .env")
	initFlag := flag.Bool("init", false, "create default config.json (seeding card from .env on first run) and exit")
	flag.Parse()
	dir := *dirFlag
	envPath := filepath.Join(dir, ".env")
	env := parseDotEnv(envPath)
	if *initFlag {
		api := newTGAPI("dummy")
		if _, err := newBot(api, dir, 0, env); err != nil {
			log.Printf("init failed: %v", err)
			os.Exit(1)
		}
		return
	}
	token := strings.TrimSpace(env["BOT_TOKEN"])
	adminID, _ := strconv.ParseInt(strings.TrimSpace(env["ADMIN_CHAT_ID"]), 10, 64)
	if token == "" || adminID == 0 {
		fmt.Fprintln(os.Stderr, "jooony-support-bot: BOT_TOKEN/ADMIN_CHAT_ID در .env خالی است؛ برنامه بدون خطا خارج شد.")
		fmt.Fprintln(os.Stderr, "nano /opt/jooony-support-bot/.env  → سپس: systemctl enable --now jooony-support-bot.service")
		return
	}
	api := newTGAPI(token)
	bot, err := newBot(api, dir, adminID, env)
	if err != nil {
		log.Printf("startup failed: %v", err)
		os.Exit(1)
	}
	log.Printf("jooony-support-bot started (admin configured, long polling)")
	var offset int64
	for {
		ups, err := api.getUpdates(offset, 25)
		if err != nil {
			log.Printf("poll error: %v", err)
			time.Sleep(3 * time.Second)
			continue
		}
		for _, u := range ups {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			bot.handleUpdate(u)
		}
	}
}
