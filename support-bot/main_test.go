package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type sentMsg struct {
	chatID    int64
	text      string
	parseMode string
	markup    interface{}
	id        int64
	photo     string
}

type fakeAPI struct {
	nextID  int64
	msgs    []sentMsg
	photos  []sentMsg
	edits   []sentMsg
	docs    []string
	answers []string
	failFor map[int64]bool
}

func (f *fakeAPI) sendMessage(chatID int64, text, parseMode string, markup interface{}) (int64, error) {
	if f.failFor[chatID] {
		return 0, errors.New("telegram: Forbidden: bot was blocked by the user")
	}
	f.nextID++
	f.msgs = append(f.msgs, sentMsg{chatID: chatID, text: text, parseMode: parseMode, markup: markup, id: f.nextID})
	return f.nextID, nil
}

func (f *fakeAPI) sendPhoto(chatID int64, fileID, caption, parseMode string, markup interface{}) (int64, error) {
	if f.failFor[chatID] {
		return 0, errors.New("telegram: Forbidden: bot was blocked by the user")
	}
	f.nextID++
	f.photos = append(f.photos, sentMsg{chatID: chatID, text: caption, parseMode: parseMode, markup: markup, id: f.nextID, photo: fileID})
	return f.nextID, nil
}

func (f *fakeAPI) editMessageText(chatID int64, messageID int64, text, parseMode string, markup interface{}) error {
	f.edits = append(f.edits, sentMsg{chatID: chatID, text: text, parseMode: parseMode, markup: markup, id: messageID})
	return nil
}

func (f *fakeAPI) editMessageReplyMarkup(chatID int64, messageID int64, markup interface{}) error {
	f.edits = append(f.edits, sentMsg{chatID: chatID, markup: markup, id: messageID})
	return nil
}

func (f *fakeAPI) answerCallback(callbackID, text string) error {
	f.answers = append(f.answers, text)
	return nil
}

func (f *fakeAPI) sendDocument(chatID int64, filePath, caption string) error {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	if strings.Contains(string(data), "BOT_TOKEN") || strings.Contains(string(data), "SECRET") {
		return errors.New("refusing to send secret-looking file")
	}
	f.docs = append(f.docs, filePath)
	return nil
}

func newTestBot(t *testing.T) (*Bot, *fakeAPI, string) {
	t.Helper()
	dir := t.TempDir()
	fake := &fakeAPI{failFor: map[int64]bool{}}
	b, err := newBot(fake, dir, 1000, map[string]string{})
	if err != nil {
		t.Fatalf("newBot: %v", err)
	}
	b.ghFetcher = func() string { return "v2.1.3" }
	return b, fake, dir
}

func userUpdate(uid int64, text string) Update {
	return Update{UpdateID: 1, Message: &Message{
		MessageID: 10, From: &User{ID: uid, FirstName: "علی", Username: "ali"},
		Chat: Chat{ID: uid, Type: "private"}, Text: text,
	}}
}

func adminUpdate(b *Bot, text string) Update {
	return Update{UpdateID: 1, Message: &Message{
		MessageID: 20, From: &User{ID: b.adminID, FirstName: "ادمین"},
		Chat: Chat{ID: b.adminID, Type: "private"}, Text: text,
	}}
}

func adminCallbackUpdate(b *Bot, data string) Update {
	return Update{UpdateID: 1, CallbackQuery: &CallbackQuery{
		ID: "cb1", From: &User{ID: b.adminID},
		Message: &Message{MessageID: 900, Chat: Chat{ID: b.adminID, Type: "private"}, Text: "menu"},
		Data:    data,
	}}
}

func userCallbackUpdate(uid int64, data string) Update {
	return Update{UpdateID: 1, CallbackQuery: &CallbackQuery{
		ID: "cb2", From: &User{ID: uid},
		Message: &Message{MessageID: 901, Chat: Chat{ID: uid, Type: "private"}, Text: "x"},
		Data:    data,
	}}
}

func lastMsgTo(t *testing.T, f *fakeAPI, chatID int64) sentMsg {
	t.Helper()
	for i := len(f.msgs) - 1; i >= 0; i-- {
		if f.msgs[i].chatID == chatID {
			return f.msgs[i]
		}
	}
	t.Fatalf("no message sent to %d", chatID)
	return sentMsg{}
}

func countMsgsTo(f *fakeAPI, chatID int64, substr string) int {
	n := 0
	for _, m := range f.msgs {
		if m.chatID == chatID && strings.Contains(m.text, substr) {
			n++
		}
	}
	return n
}

func replyRows(markup interface{}) [][]string {
	rk, ok := markup.(replyKeyboard)
	if !ok {
		return nil
	}
	return rk.Keyboard
}

func flattenRows(rows [][]string) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r...)
	}
	return out
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func inlineCallbacks(markup interface{}) []string {
	ik, ok := markup.(inlineKeyboard)
	if !ok {
		return nil
	}
	var out []string
	for _, row := range ik.InlineKeyboard {
		for _, btn := range row {
			out = append(out, btn.CallbackData)
		}
	}
	return out
}

func feedbackForward(t *testing.T, b *Bot, f *fakeAPI, uid int64, text string) sentMsg {
	t.Helper()
	b.handleUpdate(userUpdate(uid, btnIdea))
	b.handleUpdate(userUpdate(uid, text))
	for i := len(f.msgs) - 1; i >= 0; i-- {
		if f.msgs[i].chatID == b.adminID && strings.Contains(f.msgs[i].text, "🗂 دسته:") {
			return f.msgs[i]
		}
	}
	t.Fatalf("no feedback forwarded to admin")
	return sentMsg{}
}

func TestButtonVisibilityToggles(t *testing.T) {
	b, f, dir := newTestBot(t)
	// Non-admin sees exactly the 4 enabled buttons.
	b.handleUpdate(userUpdate(2000, "/start"))
	got := flattenRows(replyRows(lastMsgTo(t, f, 2000).markup))
	for _, want := range []string{btnIdea, btnBug, btnDonate, btnGuide} {
		if !containsStr(got, want) {
			t.Fatalf("user /start missing %q in %v", want, got)
		}
	}
	if containsStr(got, btnAdmin) {
		t.Fatal("non-admin must not see admin button")
	}
	// Admin sees the extra admin button.
	b.handleUpdate(adminUpdate(b, "/start"))
	if !containsStr(flattenRows(replyRows(lastMsgTo(t, f, b.adminID).markup)), btnAdmin) {
		t.Fatal("admin /start missing admin button")
	}
	// Admin turns donate off via inline toggle; persisted immediately.
	b.handleUpdate(adminCallbackUpdate(b, "toggle:donate"))
	cfgDisk, fresh, err := loadConfig(filepath.Join(dir, "config.json"))
	if err != nil || fresh {
		t.Fatalf("loadConfig: %v fresh=%v", err, fresh)
	}
	if cfgDisk.Buttons.Donate {
		t.Fatal("donate toggle not persisted to config.json")
	}
	b.handleUpdate(userUpdate(2000, "/start"))
	got = flattenRows(replyRows(lastMsgTo(t, f, 2000).markup))
	if containsStr(got, btnDonate) {
		t.Fatal("donate button still visible after toggle off")
	}
	if !containsStr(got, btnIdea) {
		t.Fatal("other buttons should stay visible")
	}
	// Turn all off: non-admin gets no keyboard, admin still gets admin row.
	for _, cb := range []string{"toggle:idea", "toggle:bug", "toggle:guide"} {
		b.handleUpdate(adminCallbackUpdate(b, cb))
	}
	b.handleUpdate(userUpdate(2000, "/start"))
	if lastMsgTo(t, f, 2000).markup != nil {
		t.Fatalf("all buttons off should send no keyboard, got %#v", lastMsgTo(t, f, 2000).markup)
	}
	b.handleUpdate(adminUpdate(b, "/start"))
	got = flattenRows(replyRows(lastMsgTo(t, f, b.adminID).markup))
	if len(got) != 1 || got[0] != btnAdmin {
		t.Fatalf("admin keyboard after all off = %v", got)
	}
	// Disabled button text should answer politely and not create pending state.
	b.handleUpdate(userUpdate(2000, btnDonate))
	if !strings.Contains(lastMsgTo(t, f, 2000).text, "غیرفعال") {
		t.Fatal("disabled donate should send polite disabled message")
	}
}

func TestNonAdminBlocked(t *testing.T) {
	b, f, _ := newTestBot(t)
	b.handleUpdate(userUpdate(2100, "/admin"))
	if !strings.Contains(lastMsgTo(t, f, 2100).text, "دسترسی ندارید") {
		t.Fatal("/admin must deny non-admin")
	}
	b.handleUpdate(userUpdate(2100, btnAdmin))
	if !strings.Contains(lastMsgTo(t, f, 2100).text, "دسترسی ندارید") {
		t.Fatal("admin button must deny non-admin")
	}
	beforeEdits := len(f.edits)
	for _, cb := range []string{"admin:menu", "toggle:idea", "ban:555", "admin:backup", "admin:broadcast", "reply:555"} {
		b.handleUpdate(userCallbackUpdate(2100, cb))
	}
	if len(f.edits) != beforeEdits {
		t.Fatal("non-admin callbacks must not edit admin messages")
	}
	if len(f.docs) != 0 {
		t.Fatal("non-admin must not receive backup")
	}
	if b.cfg.Buttons.Ideas != true {
		t.Fatal("non-admin toggle changed config")
	}
	if len(b.st.Banned) != 0 {
		t.Fatal("non-admin ban changed state")
	}
	if _, ok := b.pending[2100]; ok {
		t.Fatal("non-admin reply callback created pending state")
	}
	if len(f.answers) < 6 {
		t.Fatalf("expected denial answers for all callbacks, got %d", len(f.answers))
	}
	for _, a := range f.answers {
		if !strings.Contains(a, "دسترسی ندارید") {
			t.Fatalf("expected access-denied answer, got %q", a)
		}
	}
}

func TestDonateCardVisibilityAndSeed(t *testing.T) {
	b, f, dir := newTestBot(t)
	// Card hidden while empty; default USDT shown in one-tap <code> tags.
	b.handleUpdate(userUpdate(2200, btnDonate))
	txt := lastMsgTo(t, f, 2200).text
	if strings.Contains(txt, "کارت به کارت") {
		t.Fatal("card section must be hidden while card number is empty")
	}
	if !strings.Contains(txt, "<code>"+defaultBEP20+"</code>") || !strings.Contains(txt, "<code>"+defaultTRC20+"</code>") {
		t.Fatalf("USDT addresses missing code tags: %s", txt)
	}
	// Admin sets card + owner through prompt flow.
	b.handleUpdate(adminCallbackUpdate(b, "ad:set:card"))
	if p := b.pending[b.adminID]; p == nil || p.Kind != "donate_card" {
		t.Fatalf("card prompt did not set pending state: %+v", p)
	}
	prompt := lastMsgTo(t, f, b.adminID)
	if !containsStr(inlineCallbacks(prompt.markup), "cancel") {
		t.Fatal("card prompt missing cancel button")
	}
	b.handleUpdate(adminUpdate(b, "6037-1234-5678-9012"))
	if b.cfg.Donate.CardNumber != "6037123456789012" {
		t.Fatalf("card not normalized/saved: %q", b.cfg.Donate.CardNumber)
	}
	b.handleUpdate(adminCallbackUpdate(b, "ad:set:owner"))
	b.handleUpdate(adminUpdate(b, "مریم رضایی"))
	if b.cfg.Donate.CardOwner != "مریم رضایی" {
		t.Fatalf("owner not saved: %q", b.cfg.Donate.CardOwner)
	}
	b.handleUpdate(userUpdate(2200, btnDonate))
	txt = lastMsgTo(t, f, 2200).text
	if !strings.Contains(txt, "کارت به کارت") || !strings.Contains(txt, "<code>6037123456789012</code>") || !strings.Contains(txt, "مریم رضایی") {
		t.Fatalf("card section not shown cleanly: %s", txt)
	}
	// Persisted on disk.
	cfgDisk, _, _ := loadConfig(filepath.Join(dir, "config.json"))
	if cfgDisk.Donate.CardNumber != "6037123456789012" || cfgDisk.Donate.CardOwner != "مریم رضایی" {
		t.Fatalf("card not persisted: %+v", cfgDisk.Donate)
	}
	// Admin clears card → hidden again.
	b.handleUpdate(adminCallbackUpdate(b, "ad:clear_card"))
	b.handleUpdate(userUpdate(2200, btnDonate))
	if strings.Contains(lastMsgTo(t, f, 2200).text, "کارت به کارت") {
		t.Fatal("card must hide again after clear")
	}
	// Fresh install seeded from .env CARD_NUMBER/CARD_OWNER.
	dir2 := t.TempDir()
	f2 := &fakeAPI{failFor: map[int64]bool{}}
	b2, err := newBot(f2, dir2, 1000, map[string]string{"CARD_NUMBER": "1111222233334444", "CARD_OWNER": "تست"})
	if err != nil {
		t.Fatal(err)
	}
	if b2.cfg.Donate.CardNumber != "1111222233334444" || b2.cfg.Donate.CardOwner != "تست" {
		t.Fatalf("env card seed failed: %+v", b2.cfg.Donate)
	}
	// Existing config with cleared card must NOT be re-seeded from .env.
	b2.cfg.Donate.CardNumber = ""
	_ = b2.saveConfig()
	b3, err := newBot(f2, dir2, 1000, map[string]string{"CARD_NUMBER": "9999888877776666"})
	if err != nil {
		t.Fatal(err)
	}
	if b3.cfg.Donate.CardNumber != "" {
		t.Fatalf("existing config re-seeded from env: %q", b3.cfg.Donate.CardNumber)
	}
}

func TestFeedbackPauseCancelAndState(t *testing.T) {
	b, f, dir := newTestBot(t)
	// Pause via admin toggle.
	b.handleUpdate(adminCallbackUpdate(b, "admin:pause"))
	if !b.cfg.FeedbackPaused {
		t.Fatal("admin:pause did not set pause")
	}
	if c, _, _ := loadConfig(filepath.Join(dir, "config.json")); !c.FeedbackPaused {
		t.Fatal("pause not persisted")
	}
	b.handleUpdate(userUpdate(2300, btnIdea))
	if !strings.Contains(lastMsgTo(t, f, 2300).text, "متوقف") {
		t.Fatal("paused mode must answer with polite paused message")
	}
	if b.pending[2300] != nil {
		t.Fatal("paused feedback must not create pending state")
	}
	if countMsgsTo(f, b.adminID, "🗂 دسته:") != 0 {
		t.Fatal("paused feedback must not be forwarded")
	}
	// Pause again → open.
	b.handleUpdate(adminCallbackUpdate(b, "admin:pause"))
	if b.cfg.FeedbackPaused {
		t.Fatal("second toggle should reopen feedback")
	}
	// User input prompt offers cancel; cancel clears pending, no forward.
	b.handleUpdate(userUpdate(2300, btnIdea))
	if b.pending[2300] == nil || b.pending[2300].Kind != "idea" {
		t.Fatal("feedback prompt did not set pending")
	}
	if !containsStr(flattenRows(replyRows(lastMsgTo(t, f, 2300).markup)), btnCancel) {
		t.Fatal("feedback prompt missing cancel button")
	}
	b.handleUpdate(userUpdate(2300, btnCancel))
	if b.pending[2300] != nil {
		t.Fatal("cancel did not clear pending state")
	}
	if countMsgsTo(f, b.adminID, "🗂 دسته:") != 0 {
		t.Fatal("cancelled feedback was forwarded")
	}
	// Admin pauses while user is mid-prompt → input rejected, no forward.
	b.handleUpdate(userUpdate(2300, btnIdea))
	b.handleUpdate(adminCallbackUpdate(b, "admin:pause"))
	b.handleUpdate(userUpdate(2300, "متن در زمان توقف"))
	if !strings.Contains(lastMsgTo(t, f, 2300).text, "متوقف") || b.pending[2300] != nil {
		t.Fatal("mid-prompt pause must reject input and clear pending")
	}
	if countMsgsTo(f, b.adminID, "🗂 دسته:") != 0 {
		t.Fatal("feedback during pause was forwarded")
	}
}

func TestRateLimitAndLengthCap(t *testing.T) {
	b, f, _ := newTestBot(t)
	base := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	cur := base
	b.now = func() time.Time { return cur }
	for i := 0; i < 5; i++ {
		b.handleUpdate(userUpdate(2400, btnIdea))
		b.handleUpdate(userUpdate(2400, "ایده شماره "+string(rune('۱'+i))))
		if b.st.Ideas != i+1 {
			t.Fatalf("idea %d not counted: %d", i+1, b.st.Ideas)
		}
	}
	if countMsgsTo(f, b.adminID, "🗂 دسته:") != 5 {
		t.Fatalf("expected 5 forwarded feedbacks, got %d", countMsgsTo(f, b.adminID, "🗂 دسته:"))
	}
	// 6th within 10 minutes is rate-limited.
	b.handleUpdate(userUpdate(2400, btnIdea))
	b.handleUpdate(userUpdate(2400, "ایده ششم"))
	if !strings.Contains(lastMsgTo(t, f, 2400).text, "زیاد") {
		t.Fatalf("6th feedback should be rate limited, got %q", lastMsgTo(t, f, 2400).text)
	}
	if countMsgsTo(f, b.adminID, "🗂 دسته:") != 5 {
		t.Fatal("rate-limited feedback was forwarded")
	}
	// After the window passes, user can send again.
	cur = base.Add(11 * time.Minute)
	b.handleUpdate(userUpdate(2400, btnIdea))
	b.handleUpdate(userUpdate(2400, "ایده هفتم"))
	if b.st.Ideas != 6 {
		t.Fatalf("after window, ideas=%d want 6", b.st.Ideas)
	}
	// Length cap > 3000 chars rejected, state kept, shorter text accepted.
	b.handleUpdate(userUpdate(2401, btnIdea))
	b.handleUpdate(userUpdate(2401, strings.Repeat("ب", 3001)))
	if !strings.Contains(lastMsgTo(t, f, 2401).text, "۳۰۰۰") {
		t.Fatalf("too-long feedback should get length-cap message, got %q", lastMsgTo(t, f, 2401).text)
	}
	if b.pending[2401] == nil {
		t.Fatal("too-long input should keep pending state for retry")
	}
	if countMsgsTo(f, b.adminID, "ایده‌های طولانی") != 0 {
		t.Fatal("oversized feedback forwarded")
	}
	b.handleUpdate(userUpdate(2401, strings.Repeat("ب", 3000)))
	if b.st.Ideas != 7 || b.pending[2401] != nil {
		t.Fatal("3000-char feedback should be accepted")
	}
}

func TestBanUnbanToggleAndListView(t *testing.T) {
	b, f, _ := newTestBot(t)
	fwd := feedbackForward(t, b, f, 3000, "پیام تست")
	cbs := inlineCallbacks(fwd.markup)
	if !containsStr(cbs, "reply:3000") || !containsStr(cbs, "ban:3000") {
		t.Fatalf("forwarded feedback buttons = %v", cbs)
	}
	// Ban via inline button on the forwarded message.
	cq := adminCallbackUpdate(b, "ban:3000")
	cq.CallbackQuery.Message.Text = fwd.text
	cq.CallbackQuery.Message.MessageID = fwd.id
	b.handleUpdate(cq)
	if !b.st.Banned["3000"] {
		t.Fatal("ban callback did not ban user")
	}
	if !strings.Contains(f.answers[len(f.answers)-1], "مسدود شد") {
		t.Fatalf("ban answer = %q", f.answers[len(f.answers)-1])
	}
	if edits := f.edits[len(f.edits)-1]; !containsStr(inlineCallbacks(edits.markup), "unban:3000") {
		t.Fatalf("message keyboard not updated to unban: %v", inlineCallbacks(edits.markup))
	}
	b.handleUpdate(userUpdate(3000, btnIdea))
	if !strings.Contains(lastMsgTo(t, f, 3000).text, "مسدود شده") || b.pending[3000] != nil {
		t.Fatal("banned user must be blocked politely")
	}
	if countMsgsTo(f, b.adminID, "🗂 دسته:") != 1 {
		t.Fatal("banned user feedback was forwarded")
	}
	// Stale "ban:" button toggles back to unban.
	cq2 := adminCallbackUpdate(b, "ban:3000")
	cq2.CallbackQuery.Message.Text = fwd.text
	b.handleUpdate(cq2)
	if b.st.Banned["3000"] {
		t.Fatal("second ban click should toggle unban")
	}
	// Explicit unban callback + banned list view + unban by numeric ID.
	b.handleUpdate(adminCallbackUpdate(b, "ban:3000"))
	if !b.st.Banned["3000"] {
		t.Fatal("re-ban failed")
	}
	b.handleUpdate(adminCallbackUpdate(b, "admin:banned"))
	if b.pending[b.adminID] == nil || b.pending[b.adminID].Kind != "unban_id" {
		t.Fatal("banned list view should accept numeric ID input")
	}
	if !strings.Contains(f.edits[len(f.edits)-1].text, "3000") {
		t.Fatal("banned list missing banned id")
	}
	b.handleUpdate(adminUpdate(b, "3000"))
	if b.st.Banned["3000"] {
		t.Fatal("unban by numeric id failed")
	}
	// Admin cannot ban self.
	b.handleUpdate(adminCallbackUpdate(b, "ban:1000"))
	if b.st.Banned["1000"] {
		t.Fatal("admin must not be bannable")
	}
}

func TestBroadcastConfirmationFlow(t *testing.T) {
	b, f, _ := newTestBot(t)
	for _, uid := range []int64{4001, 4002, 4003} {
		b.handleUpdate(userUpdate(uid, "/start"))
	}
	b.handleUpdate(adminCallbackUpdate(b, "ban:4002"))
	if len(b.st.Banned) != 1 {
		t.Fatal("setup ban failed")
	}
	f.failFor[4003] = true
	beforeAdmin := len(f.msgs)
	b.handleUpdate(adminCallbackUpdate(b, "admin:broadcast"))
	if p := b.pending[b.adminID]; p == nil || p.Kind != "broadcast" {
		t.Fatal("broadcast prompt missing pending state")
	}
	if !containsStr(inlineCallbacks(lastMsgTo(t, f, b.adminID).markup), "cancel") {
		t.Fatal("broadcast prompt missing cancel")
	}
	b.handleUpdate(adminUpdate(b, "سلام جووونی"))
	confirm := lastMsgTo(t, f, b.adminID)
	if !strings.Contains(confirm.text, "2") {
		t.Fatalf("confirmation should show 2 eligible recipients: %q", confirm.text)
	}
	cbs := inlineCallbacks(confirm.markup)
	if !containsStr(cbs, "bc:yes") || !containsStr(cbs, "bc:no") {
		t.Fatalf("confirmation buttons = %v", cbs)
	}
	// Confirmation step must not have sent anything to users yet.
	if countMsgsTo(f, 4001, "سلام جووونی") != 0 {
		t.Fatal("broadcast sent before confirmation")
	}
	// Cancel path.
	b.handleUpdate(adminCallbackUpdate(b, "bc:no"))
	if b.bcText != "" {
		t.Fatal("bc:no did not clear pending broadcast text")
	}
	if countMsgsTo(f, 4001, "سلام جووونی") != 0 {
		t.Fatal("cancelled broadcast was sent")
	}
	// Confirm path.
	b.handleUpdate(adminCallbackUpdate(b, "admin:broadcast"))
	b.handleUpdate(adminUpdate(b, "خبر مهم"))
	b.handleUpdate(adminCallbackUpdate(b, "bc:yes"))
	if countMsgsTo(f, 4001, "خبر مهم") != 1 {
		t.Fatal("broadcast not sent to user 4001")
	}
	if countMsgsTo(f, 4002, "خبر مهم") != 0 {
		t.Fatal("banned user 4002 received broadcast")
	}
	report := f.edits[len(f.edits)-1].text
	if !strings.Contains(report, "ارسال موفق: <b>1</b>") || !strings.Contains(report, "ناموفق: <b>1</b>") || !strings.Contains(report, "رد شده (مسدود): <b>1</b>") {
		t.Fatalf("broadcast report wrong: %q", report)
	}
	if len(f.msgs) <= beforeAdmin {
		t.Fatal("no messages recorded")
	}
}

func TestAtomicPersistence(t *testing.T) {
	b, f, dir := newTestBot(t)
	b.handleUpdate(userUpdate(2500, "/start"))
	b.handleUpdate(adminCallbackUpdate(b, "toggle:guide"))
	feedbackForward(t, b, f, 2501, "متن ذخیره")
	for _, name := range []string{"config.json", "state.json", "replies.json"} {
		p := filepath.Join(dir, name)
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("%s missing: %v", name, err)
		}
		if st.Mode().Perm() != 0600 {
			t.Fatalf("%s mode = %o, want 0600", name, st.Mode().Perm())
		}
		data, _ := os.ReadFile(p)
		var js interface{}
		if err := json.Unmarshal(data, &js); err != nil {
			t.Fatalf("%s invalid JSON: %v", name, err)
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	cfgLoaded, fresh, err := loadConfig(filepath.Join(dir, "config.json"))
	if err != nil || fresh || cfgLoaded.Buttons.Guide {
		t.Fatalf("reloaded config mismatch: %+v %v %v", cfgLoaded, fresh, err)
	}
	// Reloading state + replies from disk keeps counters and mapping.
	stLoaded := loadState(filepath.Join(dir, "state.json"))
	if len(stLoaded.Users) < 2 || stLoaded.Ideas != 1 {
		t.Fatalf("state not persisted: %+v", stLoaded)
	}
	repLoaded := loadReplies(filepath.Join(dir, "replies.json"))
	if len(repLoaded.Map) != 1 {
		t.Fatalf("replies not persisted: %+v", repLoaded)
	}
}

func TestTwoWayReplyMapping(t *testing.T) {
	b, f, dir := newTestBot(t)
	fwd := feedbackForward(t, b, f, 5000, "سوال کاربر")
	rep := loadReplies(filepath.Join(dir, "replies.json"))
	if rep.Map[strconvItoa(fwd.id)] != 5000 {
		t.Fatalf("forwarded message id not mapped in replies.json: %+v", rep.Map)
	}
	// Native swipe-reply from admin to the forwarded message.
	u := adminUpdate(b, "پاسخ ادمین")
	u.Message.ReplyToMessage = &Message{MessageID: fwd.id}
	b.handleUpdate(u)
	if countMsgsTo(f, 5000, "پاسخ ادمین") != 1 {
		t.Fatal("swipe-reply not delivered to user")
	}
	// Inline reply button → pending prompt → admin text delivered.
	b.handleUpdate(adminCallbackUpdate(b, "reply:5000"))
	if p := b.pending[b.adminID]; p == nil || p.Kind != "reply" || p.Target != 5000 {
		t.Fatalf("reply button did not set pending: %+v", p)
	}
	if !containsStr(inlineCallbacks(lastMsgTo(t, f, b.adminID).markup), "cancel") {
		t.Fatal("reply prompt missing cancel button")
	}
	b.handleUpdate(adminUpdate(b, "پاسخ از دکمه"))
	if countMsgsTo(f, 5000, "پاسخ از دکمه") != 1 {
		t.Fatal("inline reply not delivered to user")
	}
	if b.pending[b.adminID] != nil {
		t.Fatal("reply pending not cleared after sending")
	}
	// replies.json capped at last 1000 entries.
	for i := 0; i < 1005; i++ {
		b.addReply(int64(700000+i), 6000)
	}
	if len(b.rep.Order) != maxReplies || len(b.rep.Map) != maxReplies {
		t.Fatalf("replies cap not enforced: order=%d map=%d", len(b.rep.Order), len(b.rep.Map))
	}
	if _, ok := b.rep.Map[strconvItoa(700000)]; ok {
		t.Fatal("oldest reply mapping should be dropped")
	}
	repDisk := loadReplies(filepath.Join(dir, "replies.json"))
	if len(repDisk.Map) != maxReplies {
		t.Fatalf("capped replies.json on disk has %d", len(repDisk.Map))
	}
}

func TestBackupTextsStatsAndCancel(t *testing.T) {
	b, f, dir := newTestBot(t)
	// .env exists with a fake secret and must never be sent/logged.
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(envPath, []byte("DUMMY_ENV_SECRET=ABC123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	b.handleUpdate(adminCallbackUpdate(b, "admin:backup"))
	if len(f.docs) != 1 {
		t.Fatalf("expected 1 backup doc, got %d", len(f.docs))
	}
	if filepath.Base(f.docs[0]) != "config.json" {
		t.Fatalf("backup sent %q, want config.json", f.docs[0])
	}
	data, _ := os.ReadFile(f.docs[0])
	if strings.Contains(string(data), "ABC123") {
		t.Fatal("backup leaked .env content")
	}
	if strings.Contains(envPath, filepath.Base(f.docs[0])) && filepath.Base(f.docs[0]) != "config.json" {
		t.Fatal("env path sent")
	}
	// Edit welcome + guide; text is escaped for HTML parse mode.
	b.handleUpdate(adminCallbackUpdate(b, "ad:edit:welcome"))
	b.handleUpdate(adminUpdate(b, "سلام <تازه>"))
	b.handleUpdate(userUpdate(2600, "/start"))
	welcome := lastMsgTo(t, f, 2600).text
	if !strings.Contains(welcome, "سلام &lt;تازه&gt;") {
		t.Fatalf("welcome not updated/escaped: %q", welcome)
	}
	b.handleUpdate(adminCallbackUpdate(b, "ad:edit:guide"))
	b.handleUpdate(adminUpdate(b, "راهنمای تازه: https://example.com"))
	b.handleUpdate(userUpdate(2600, btnGuide))
	guide := lastMsgTo(t, f, 2600).text
	if !strings.Contains(guide, "راهنمای تازه") || !strings.Contains(guide, "<code>v2.1.3</code>") {
		t.Fatalf("guide/tag missing: %q", guide)
	}
	// Cancel inline button clears pending edit; following text is not applied.
	b.handleUpdate(adminCallbackUpdate(b, "ad:set:card"))
	b.handleUpdate(adminCallbackUpdate(b, "cancel"))
	if b.pending[b.adminID] != nil {
		t.Fatal("inline cancel did not clear pending")
	}
	// Start state for stats: one idea, one bug.
	b.handleUpdate(userUpdate(2601, btnBug))
	b.handleUpdate(userUpdate(2601, "باگ تست"))
	b.handleUpdate(userUpdate(2601, btnIdea))
	b.handleUpdate(userUpdate(2601, "ایده تست"))
	b.handleUpdate(adminCallbackUpdate(b, "admin:stats"))
	stats := f.edits[len(f.edits)-1].text
	for _, want := range []string{"کاربران یکتا", "ایده‌ها", "باگ‌ها", "مسدودشده‌ها"} {
		if !strings.Contains(stats, want) {
			t.Fatalf("stats missing %q: %s", want, stats)
		}
	}
	if !strings.Contains(stats, "<b>1</b>") {
		t.Fatalf("stats should include counts: %s", stats)
	}
}

func TestGitHubVersionCacheAndHide(t *testing.T) {
	b, f, _ := newTestBot(t)
	base := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	cur := base
	b.now = func() time.Time { return cur }
	calls := 0
	b.ghFetcher = func() string { calls++; return "v2.1.3" }
	b.handleUpdate(userUpdate(2700, btnGuide))
	if !strings.Contains(lastMsgTo(t, f, 2700).text, "آخرین نسخهٔ منتشرشده: <code>v2.1.3</code>") {
		t.Fatalf("guide missing version line: %q", lastMsgTo(t, f, 2700).text)
	}
	cur = base.Add(5 * time.Minute)
	b.handleUpdate(userUpdate(2700, btnGuide))
	if calls != 1 {
		t.Fatalf("GitHub API should be cached for 10 minutes, calls=%d", calls)
	}
	cur = base.Add(11 * time.Minute)
	b.handleUpdate(userUpdate(2700, btnGuide))
	if calls != 2 {
		t.Fatalf("cache should expire after 10 minutes, calls=%d", calls)
	}
	// Failing fetch → version line hidden gracefully, no error message.
	b.ghFetcher = func() string { return "" }
	cur = base.Add(22 * time.Minute)
	b.handleUpdate(userUpdate(2700, btnGuide))
	if strings.Contains(lastMsgTo(t, f, 2700).text, "آخرین نسخه") {
		t.Fatal("version line should be hidden when GitHub is unreachable")
	}
}

func strconvItoa(n int64) string { return strconv.FormatInt(n, 10) }
