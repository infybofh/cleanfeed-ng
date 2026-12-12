package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	testkit "github.com/go-while/nntp-testkit"
	"github.com/go-while/nntp-testkit/client"
	"github.com/go-while/nntp-testkit/proc"
)

const (
	// EnvPrefix points at an INN installation (bin/innd, bin/ctlinnd, bin/makedbz).
	// When unset, stock Debian inn2 (/usr/lib/news) is used if present.
	EnvPrefix = "INN_PREFIX"

	// EnvFilter overrides the path to the cleanfeed script under test.
	// When unset, ../../cleanfeed (relative to tests/e2e/) is used.
	EnvFilter = "CLEANFEED_FILTER"

	// EnvNewsErr optionally points at INN's news.err file (defaults to
	// /var/log/news/news.err when readable) to scan for Perl die errors.
	EnvNewsErr = "INN_E2E_NEWS_ERR"

	// EnvExpect gates fix-specific tests to the branch(es) under test:
	//   - unset, "", or "all": run all tests (shared + all 11 fix tests)
	//   - "base", "282bf3d", or "none": run shared tests only
	//   - comma-separated branch or topic names (e.g. "fix/cf-trusted-bypass" or
	//     "trusted-bypass,url-gate"): run shared tests plus only the listed fix tests.
	EnvExpect = "CLEANFEED_E2E_EXPECT"

	// PeerIP is the loopback address configured as a feeding peer in incoming.conf.
	PeerIP = "127.0.0.2"

	// PathHost is the scratch site's pathhost and domain.
	PathHost = "e2e.invalid"

	// maxCmdOutput caps captured stdout+stderr from any helper subprocess.
	maxCmdOutput = 256 << 10
)

var idSeq atomic.Int64

// requireFix skips t unless CLEANFEED_E2E_EXPECT includes branch (accepting either
// "fix/cf-<topic>" or "<topic>"). Unset or "all" runs every fix test.
func requireFix(t *testing.T, branch string) {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv(EnvExpect))
	if raw == "" || strings.EqualFold(raw, "all") {
		return
	}
	wantFull := strings.ToLower(branch)
	wantShort := strings.TrimPrefix(wantFull, "fix/cf-")
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" || tok == "base" || tok == "282bf3d" || tok == "none" {
			continue
		}
		if tok == wantFull || strings.TrimPrefix(tok, "fix/cf-") == wantShort {
			return
		}
	}
	t.Skipf("gated on %s (%s=%q)", branch, EnvExpect, raw)
}

// limitedBuffer caps buffered bytes from a subprocess so output cannot grow without bound.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			l.buf.Write(p)
		} else {
			l.buf.Write(p[:rem])
			l.truncated += len(p) - rem
		}
	} else {
		l.truncated += len(p)
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	if l.truncated > 0 {
		return l.buf.String() + fmt.Sprintf("\n[... %d bytes truncated ...]\n", l.truncated)
	}
	return l.buf.String()
}

// Group describes one newsgroup in the scratch site's active file.
type Group struct {
	Name string
	Flag string
}

// DefaultGroups covers ordinary text groups, binary groups, bad_bin, poison, and moderated
// groups used across the cleanfeed-ng e2e tests.
var DefaultGroups = []Group{
	{Name: "comp.misc"},
	{Name: "alt.misc"},
	{Name: "misc.general"},
	{Name: "alt.binaries.misc"},
	{Name: "alt.binaries.misc.d"},
	{Name: "newsmon"},
	{Name: "e2e.moderated", Flag: "m"},
}

// SiteOptions configures a throwaway scratch INN site with cleanfeed installed as filter_innd.pl.
type SiteOptions struct {
	Groups []Group
	// LocalConfig lines are inserted inside %config_local = ( ... ); in cleanfeed.local.
	LocalConfig []string
	// LocalExtra is verbatim Perl appended inside local_config() after %config_local
	// (for %Peer_Policies, %Hierarchy_Policies, %config_append, etc.).
	LocalExtra string
	// ExternalFiles maps cleanfeed external list filenames (bad_body, bad_url,
	// bad_url_central, bad_hosts, trusted_from, ...) to their contents.
	ExternalFiles map[string]string
	// InnConf overrides or adds inn.conf parameters.
	InnConf map[string]string
}

type expectedLog struct {
	id       string
	wantCode string // empty for accepted articles, "CF-..." for rejected articles
}

// Site is one running scratch innd instance with cleanfeed loaded as filter_innd.pl.
type Site struct {
	Dir           string
	BinDir        string
	Addr          string
	Env           []string
	Proc          *proc.Process
	ConfigDir     string
	MetricsStatus string
	NewsLog       string

	start        time.Time
	syslogFile   string
	syslogOffset int64
	syslogErr    error
	newsErrFile  string
	newsErrOff   int64
	wantLogs     []expectedLog
}

// findINNBin returns the directory containing innd, ctlinnd, and makedbz, or skips the test.
func findINNBin(tb testing.TB) string {
	tb.Helper()
	if p := os.Getenv(EnvPrefix); p != "" {
		binDir := filepath.Join(p, "bin")
		if _, err := os.Stat(filepath.Join(binDir, "innd")); err != nil {
			tb.Fatalf("%s=%s: innd not found in %s: %v", EnvPrefix, p, binDir, err)
		}
		return binDir
	}
	const debianBin = "/usr/lib/news/bin"
	if _, err := os.Stat(filepath.Join(debianBin, "innd")); err == nil {
		return debianBin
	}
	if p, err := exec.LookPath("innd"); err == nil {
		return filepath.Dir(p)
	}
	tb.Skipf("innd not found: set %s or install stock Debian inn2 (/usr/lib/news/bin/innd)", EnvPrefix)
	return ""
}

// findFilter returns the path to the cleanfeed script under test.
func findFilter(tb testing.TB) string {
	tb.Helper()
	if p := os.Getenv(EnvFilter); p != "" {
		if _, err := os.Stat(p); err != nil {
			tb.Fatalf("%s=%s: %v", EnvFilter, p, err)
		}
		return p
	}
	p, err := filepath.Abs(filepath.Join("..", "..", "cleanfeed"))
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		tb.Fatalf("cleanfeed not found at %s (override with %s): %v", p, EnvFilter, err)
	}
	return p
}

// chownTreeToNews recursively chowns dir to the "news" user when the test runs as root.
// INN tools (makedbz, innd) drop privileges to user news via ensure_news_user_grp(true, true)
// when started as root, so a root-owned 0700 scratch directory would fail with EACCES.
func chownTreeToNews(tb testing.TB, dir string) {
	tb.Helper()
	if os.Geteuid() != 0 {
		return
	}
	u, err := user.Lookup("news")
	if err != nil {
		tb.Fatalf("running as root and user \"news\" not found (run go test as news or create user news): %v", err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		tb.Fatalf("parse news uid %q: %v", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		tb.Fatalf("parse news gid %q: %v", u.Gid, err)
	}
	err = filepath.WalkDir(dir, func(path string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		return os.Chown(path, uid, gid)
	})
	if err != nil {
		tb.Fatalf("chown scratch tree %s to news (%d:%d): %v", dir, uid, gid, err)
	}
}

// NewSite builds a scratch INN site in a short temporary directory, installs cleanfeed as
// etc/filter_innd.pl, starts innd -f on a free loopback port, and verifies Perl filtering is enabled.
func NewSite(tb testing.TB, o SiteOptions) *Site {
	tb.Helper()
	binDir := findINNBin(tb)
	filterPath := findFilter(tb)
	filterSrc, err := os.ReadFile(filterPath)
	if err != nil {
		tb.Fatalf("read cleanfeed %s: %v", filterPath, err)
	}

	dir := testkit.ShortTempDir(tb)
	if err := os.Chmod(dir, 0o755); err != nil {
		tb.Fatalf("chmod %s: %v", dir, err)
	}
	port := testkit.FreePort(tb)

	s := &Site{
		Dir:           dir,
		BinDir:        binDir,
		Addr:          net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		ConfigDir:     filepath.Join(dir, "etc", "cleanfeed"),
		MetricsStatus: filepath.Join(dir, "cf", "cleanfeed.status"),
		NewsLog:       filepath.Join(dir, "log", "news"),
		start:         time.Now(),
	}
	if s.syslogFile = os.Getenv(EnvSyslog); s.syslogFile != "" {
		s.syslogOffset, s.syslogErr = syslogFileSize(s.syslogFile)
	}
	s.newsErrFile = os.Getenv(EnvNewsErr)
	if s.newsErrFile == "" {
		if _, err := os.Stat("/var/log/news/news.err"); err == nil {
			s.newsErrFile = "/var/log/news/news.err"
		}
	}
	if s.newsErrFile != "" {
		if off, err := syslogFileSize(s.newsErrFile); err == nil {
			s.newsErrOff = off
		} else {
			s.newsErrFile = ""
		}
	}

	s.Env = []string{
		"INNCONF=" + filepath.Join(dir, "etc", "inn.conf"),
		"CLEANFEED_CONFIG_DIR=" + s.ConfigDir,
	}

	for _, d := range []string{
		"etc", "etc/cleanfeed", "db", "log", "run", "tmp", "http", "cf", "cf/debug",
		"spool/articles", "spool/overview", "spool/incoming", "spool/incoming/bad",
		"spool/outgoing", "spool/archive", "spool/innfeed",
	} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			tb.Fatal(err)
		}
	}

	// Set every INN path explicitly so stock Debian inn2 (compiled with /etc/news,
	// /var/lib/news, /var/spool/news, /var/log/news, /run/news) stays 100% inside s.Dir.
	conf := map[string]string{
		"mta":                `"/bin/true %s"`,
		"ovmethod":           "tradindexed",
		"hismethod":          "hisv6",
		"pathhost":           PathHost,
		"domain":             PathHost,
		"pathnews":           dir,
		"pathbin":            binDir,
		"pathetc":            filepath.Join(dir, "etc"),
		"pathfilter":         filepath.Join(dir, "etc"),
		"pathdb":             filepath.Join(dir, "db"),
		"pathlog":            filepath.Join(dir, "log"),
		"pathrun":            filepath.Join(dir, "run"),
		"pathtmp":            filepath.Join(dir, "tmp"),
		"pathhttp":           filepath.Join(dir, "http"),
		"pathspool":          filepath.Join(dir, "spool"),
		"patharticles":       filepath.Join(dir, "spool", "articles"),
		"pathoverview":       filepath.Join(dir, "spool", "overview"),
		"pathincoming":       filepath.Join(dir, "spool", "incoming"),
		"pathoutgoing":       filepath.Join(dir, "spool", "outgoing"),
		"patharchive":        filepath.Join(dir, "spool", "archive"),
		"port":               strconv.Itoa(port),
		"bindaddress":        "127.0.0.1",
		"server":             "127.0.0.1",
		"nnrpdloadlimit":     "0",
		"dontrejectfiltered": "false",
		"remembertrash":      "false",
		"maxartsize":         "2000000",
		"artcutoff":          "0",
		"enableoverview":     "true",
	}
	for k, v := range o.InnConf {
		conf[k] = v
	}
	var innConfBuf strings.Builder
	for _, k := range slices.Sorted(maps.Keys(conf)) {
		fmt.Fprintf(&innConfBuf, "%s: %s\n", k, conf[k])
	}
	s.writeFile(tb, "etc/inn.conf", innConfBuf.String())
	s.writeFile(tb, "etc/storage.conf", "method tradspool {\n    newsgroups: *\n    class: 0\n}\n")
	s.writeFile(tb, "etc/expire.ctl", "/remember/:10\n*:A:1:10:never\n")
	s.writeFile(tb, "etc/incoming.conf", "peer e2e {\n    hostname: \""+PeerIP+"\"\n    streaming: true\n}\n")
	s.writeFile(tb, "etc/readers.conf", "auth \"local\" {\n    hosts: \"127.0.0.1, ::1, localhost\"\n    default: \"<local>\"\n}\naccess \"local\" {\n    users: \"<local>\"\n    newsgroups: \"*\"\n    access: RPAN\n}\n")
	s.writeFile(tb, "etc/newsfeeds", "ME:*::\n")
	s.writeFile(tb, "etc/moderators", "")
	s.writeFile(tb, "etc/control.ctl", "all:*:*:drop\n")
	s.writeFile(tb, "etc/filter_innd.pl", string(filterSrc))

	// Write cleanfeed.local redirecting all output paths into s.Dir/cf/ so no system
	// directories are touched.
	var cfLocal strings.Builder
	cfLocal.WriteString("sub local_config {\n")
	cfLocal.WriteString("    %config_local = (\n")
	fmt.Fprintf(&cfLocal, "        statfile => '%s',\n", filepath.Join(dir, "cf", "cleanfeed.stat"))
	fmt.Fprintf(&cfLocal, "        html_statfile => '%s',\n", filepath.Join(dir, "cf", "cleanfeed.html"))
	fmt.Fprintf(&cfLocal, "        metrics_status_file => '%s',\n", s.MetricsStatus)
	fmt.Fprintf(&cfLocal, "        metrics_csv_file => '%s',\n", filepath.Join(dir, "cf", "cleanfeed.csv"))
	fmt.Fprintf(&cfLocal, "        debug_batch_directory => '%s',\n", filepath.Join(dir, "cf", "debug"))
	cfLocal.WriteString("        policy_log_matches => 1,\n")
	cfLocal.WriteString("        timer_info => 0,\n")
	for _, line := range o.LocalConfig {
		cfLocal.WriteString("        ")
		cfLocal.WriteString(strings.TrimRight(line, "\r\n"))
		if !strings.HasSuffix(strings.TrimSpace(line), ",") {
			cfLocal.WriteByte(',')
		}
		cfLocal.WriteByte('\n')
	}
	cfLocal.WriteString("    );\n")
	if o.LocalExtra != "" {
		cfLocal.WriteString(o.LocalExtra)
		cfLocal.WriteByte('\n')
	}
	cfLocal.WriteString("}\n1;\n")
	s.writeFile(tb, "etc/cleanfeed/cleanfeed.local", cfLocal.String())

	for name, content := range o.ExternalFiles {
		s.writeFile(tb, filepath.Join("etc", "cleanfeed", name), content)
	}

	groups := o.Groups
	if groups == nil {
		groups = DefaultGroups
	}
	allGroups := append([]Group{
		{Name: "control", Flag: "n"},
		{Name: "control.cancel", Flag: "n"},
		{Name: "junk", Flag: "n"},
	}, groups...)
	var active, descs strings.Builder
	for _, g := range allGroups {
		flag := g.Flag
		if flag == "" {
			flag = "y"
		}
		fmt.Fprintf(&active, "%s 0000000000 0000000001 %s\n", g.Name, flag)
		fmt.Fprintf(&descs, "%s\tGroup %s.\n", g.Name, g.Name)
	}
	s.writeFile(tb, "db/active", active.String())
	s.writeFile(tb, "db/active.times", "")
	s.writeFile(tb, "db/newsgroups", descs.String())
	s.writeFile(tb, "db/history", "")

	// When running as root, chown the scratch tree to user news before makedbz/innd drop
	// privileges via ensure_news_user_grp(true, true).
	chownTreeToNews(tb, dir)

	if out, err := s.run("makedbz", "-i", "-o"); err != nil {
		tb.Fatalf("makedbz -i -o: %v\n%s", err, out)
	}

	tb.Cleanup(func() { s.dumpOnFailure(tb) })

	s.Proc = proc.StartTCP(tb, proc.Options{
		Path:        filepath.Join(binDir, "innd"),
		Args:        []string{"-f"},
		Env:         s.Env,
		Dir:         dir,
		Deadline:    testkit.Deadline(),
		StopTimeout: 10 * time.Second,
		LogBytes:    64 << 10,
	}, s.Addr)
	tb.Cleanup(func() { s.shutdown(tb) })

	// Verify Perl filtering came up enabled right after startup.
	mode := s.Ctlinnd(tb, "mode")
	if !strings.Contains(mode, "Perl filtering enabled") {
		tb.Fatalf("innd started without Perl filtering enabled:\n%s", mode)
	}
	return s
}

func (s *Site) writeFile(tb testing.TB, rel, content string) {
	tb.Helper()
	if err := os.WriteFile(filepath.Join(s.Dir, rel), []byte(content), 0o644); err != nil {
		tb.Fatal(err)
	}
}

func (s *Site) run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), testkit.Deadline())
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(s.BinDir, name), args...)
	cmd.Dir = s.Dir
	cmd.Env = append(os.Environ(), s.Env...)
	out := &limitedBuffer{limit: maxCmdOutput}
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	return out.String(), err
}

// Ctlinnd runs ctlinnd with a 10s protocol timeout and fails the test on error.
func (s *Site) Ctlinnd(tb testing.TB, args ...string) string {
	tb.Helper()
	out, err := s.run("ctlinnd", append([]string{"-t", "10"}, args...)...)
	if err != nil {
		tb.Fatalf("ctlinnd %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// Stop shuts innd down cleanly via ctlinnd shutdown so buffered log/news is flushed to disk.
func (s *Site) Stop(tb testing.TB) {
	tb.Helper()
	s.shutdown(tb)
	select {
	case <-s.Proc.Done():
	default:
		tb.Fatal("innd did not stop")
	}
}

func (s *Site) shutdown(tb testing.TB) {
	select {
	case <-s.Proc.Done():
		return
	default:
	}
	if out, err := s.run("ctlinnd", "-t", "10", "shutdown", "e2e test done"); err != nil {
		tb.Logf("ctlinnd shutdown: %v\n%s", err, out)
		return
	}
	select {
	case <-s.Proc.Done():
	case <-time.After(10 * time.Second):
		tb.Errorf("innd still running 10s after ctlinnd shutdown")
	}
}

func (s *Site) dumpOnFailure(tb testing.TB) {
	if !tb.Failed() {
		return
	}
	logs, _ := filepath.Glob(filepath.Join(s.Dir, "log", "*"))
	for _, name := range logs {
		if b, err := os.ReadFile(name); err == nil && len(b) > 0 {
			if len(b) > 64<<10 {
				b = b[len(b)-(64<<10):]
			}
			tb.Logf("%s:\n%s", name, b)
		}
	}
	if lines, ok := s.trySyslog(); ok && len(lines) > 0 {
		if len(lines) > 200 {
			lines = lines[len(lines)-200:]
		}
		tb.Logf("innd syslog:\n%s", strings.Join(lines, "\n"))
	}
}

// Peer dials innd from PeerIP (127.0.0.2) and reads its greeting.
func (s *Site) Peer(tb testing.TB) *client.Conn {
	tb.Helper()
	d := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(PeerIP)},
		Timeout:   testkit.Deadline(),
	}
	nc, err := d.Dial("tcp", s.Addr)
	if err != nil {
		tb.Fatalf("dial %s from %s: %v", s.Addr, PeerIP, err)
	}
	c := client.New(tb, nc)
	g, err := c.ReadGreeting()
	if err != nil {
		tb.Fatalf("peer greeting: %v", err)
	}
	c.Greeting = g
	return c
}

// FeedRaw offers one article over IHAVE from PeerIP and returns the final NNTP status code and line.
// rawArticle is normalized to CRLF, dot-stuffed, and terminated with ".\r\n".
func (s *Site) FeedRaw(tb testing.TB, id, rawArticle string) (int, string) {
	tb.Helper()
	return s.FeedWireExact(tb, id, wireRaw(rawArticle))
}

// FeedWireExact offers pre-formatted wire bytes (already dot-stuffed and ".\r\n"-terminated)
// over IHAVE without rewriting line endings, e.g. to send bare-LF body lines as a control.
func (s *Site) FeedWireExact(tb testing.TB, id, wireBytes string) (int, string) {
	tb.Helper()
	p := s.Peer(tb)
	code, line := p.Cmd("IHAVE %s", id)
	if code != 335 {
		tb.Fatalf("IHAVE %s: got %q, want 335", id, line)
	}
	if err := p.Send(wireBytes); err != nil {
		tb.Fatalf("send article %s: %v", id, err)
	}
	code, line, err := p.ReadStatus()
	if err != nil {
		tb.Fatalf("IHAVE %s final status: %v", id, err)
	}
	p.Cmd("QUIT")
	return code, line
}

// AssertAccepted feeds an article via IHAVE, decides immediately on the NNTP 235 reply,
// and records the message-id so AssertFilterHealthy verifies log/news once after innd stops.
func (s *Site) AssertAccepted(tb testing.TB, id, rawArticle string) {
	tb.Helper()
	code, line := s.FeedRaw(tb, id, rawArticle)
	if code != 235 {
		tb.Errorf("IHAVE %s: got %q (code %d), want 235 accepted", id, line, code)
		return
	}
	s.wantLogs = append(s.wantLogs, expectedLog{id: id})
}

// AssertRejected feeds an article via IHAVE, decides immediately on the NNTP 437 reply and
// [wantCode], and records the entry so AssertFilterHealthy verifies log/news once after innd stops.
func (s *Site) AssertRejected(tb testing.TB, id, rawArticle, wantCode string) {
	tb.Helper()
	s.assertRejectedWire(tb, id, wireRaw(rawArticle), wantCode)
}

// AssertRejectedAny feeds an article via IHAVE, expects 437 containing one of wantCodes,
// and records the matched code so AssertFilterHealthy verifies log/news and syslog after shutdown.
func (s *Site) AssertRejectedAny(tb testing.TB, id, rawArticle string, wantCodes ...string) {
	tb.Helper()
	code, line := s.FeedWireExact(tb, id, wireRaw(rawArticle))
	if code != 437 {
		tb.Errorf("IHAVE %s: got %q (code %d), want 437 ([%s])", id, line, code, strings.Join(wantCodes, "] or ["))
		return
	}
	matched := ""
	for _, wc := range wantCodes {
		if wc != "" && strings.Contains(line, "["+wc+"]") {
			matched = wc
			break
		}
	}
	if matched == "" {
		tb.Errorf("IHAVE %s: reply %q lacks any of [%s]", id, line, strings.Join(wantCodes, "], ["))
		return
	}
	s.wantLogs = append(s.wantLogs, expectedLog{id: id, wantCode: matched})
}

// AssertRejectedWireExact is AssertRejected for pre-formatted wire bytes (preserving bare LF).
func (s *Site) AssertRejectedWireExact(tb testing.TB, id, wireBytes, wantCode string) {
	tb.Helper()
	s.assertRejectedWire(tb, id, wireBytes, wantCode)
}

func (s *Site) assertRejectedWire(tb testing.TB, id, wireBytes, wantCode string) {
	tb.Helper()
	code, line := s.FeedWireExact(tb, id, wireBytes)
	if code != 437 {
		tb.Errorf("IHAVE %s: got %q (code %d), want 437 [%s]", id, line, code, wantCode)
		return
	}
	if wantCode != "" {
		tag := "[" + wantCode + "]"
		if !strings.Contains(line, tag) {
			tb.Errorf("IHAVE %s: reply %q lacks %s", id, line, tag)
		}
	}
	s.wantLogs = append(s.wantLogs, expectedLog{id: id, wantCode: wantCode})
}

// AssertFilterHealthy checks that Perl filtering is still enabled, feeds a deterministic
// sentinel poison crosspost, stops innd cleanly so buffered log/news flushes to disk, and
// verifies every recorded article's log/news entry and CF-* code plus syslog/news.err health.
func (s *Site) AssertFilterHealthy(tb testing.TB) {
	tb.Helper()
	mode := s.Ctlinnd(tb, "mode")
	if !strings.Contains(mode, "Perl filtering enabled") {
		tb.Errorf("Perl filtering is no longer enabled at end of test:\n%s", mode)
	}

	// Feed a deterministic sentinel poison crosspost to prove filter_art still rejects.
	sentinelID := msgID(tb)
	sentinel := buildArticle(sentinelID, "comp.misc,newsmon", "Filter health sentinel", nil, "Sentinel body.\r\n")
	code, line := s.FeedRaw(tb, sentinelID, sentinel)
	if code != 437 || !strings.Contains(line, "[CF-GROUP-POISON]") {
		tb.Errorf("sentinel poison article %s: got %q (code %d), want 437 [CF-GROUP-POISON] (filtering may be off)", sentinelID, line, code)
	} else {
		s.wantLogs = append(s.wantLogs, expectedLog{id: sentinelID, wantCode: "CF-GROUP-POISON"})
	}

	// Stop innd cleanly so stdio-buffered log/news is completely flushed before reading it once.
	s.Stop(tb)

	newsLogBytes, err := os.ReadFile(s.NewsLog)
	if err != nil {
		tb.Errorf("read %s after shutdown: %v", s.NewsLog, err)
	} else {
		newsLines := strings.Split(string(newsLogBytes), "\n")
		for _, want := range s.wantLogs {
			tag := ""
			if want.wantCode != "" {
				tag = "[" + want.wantCode + "]"
			}
			found := false
			for _, l := range newsLines {
				if strings.Contains(l, want.id) && (tag == "" || strings.Contains(l, tag)) {
					found = true
					break
				}
			}
			if !found {
				if tag != "" {
					tb.Errorf("log/news lacks %s %s after shutdown", want.id, tag)
				} else {
					tb.Errorf("log/news lacks accepted article %s after shutdown", want.id)
				}
			}
		}
	}

	fatalMarkers := []string{
		"Perl function filter_art died",
		"Perl function filter_messageid died",
		"cleanfeed-ng initialization failed",
	}
	missingSyslog := func(lines []string) []expectedLog {
		var miss []expectedLog
		for _, want := range s.wantLogs {
			if want.wantCode == "" {
				continue
			}
			tag := "[" + want.wantCode + "]"
			found := false
			for _, l := range lines {
				if strings.Contains(l, want.id) && strings.Contains(l, tag) {
					found = true
					break
				}
			}
			if !found {
				miss = append(miss, want)
			}
		}
		return miss
	}
	var (
		syslogLines []string
		syslogOK    bool
		missing     []expectedLog
	)
	if s.syslogFile != "" && s.syslogErr != nil {
		tb.Errorf("%s=%s cannot be read: %v", EnvSyslog, s.syslogFile, s.syslogErr)
	}
	syslogConfigured := s.syslogFile != "" && s.syslogErr == nil
	if syslogConfigured {
		// A configured file that never yields innd records (empty or wrong) fails below.
		missing = missingSyslog(nil)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if lines, ok := s.trySyslog(); ok {
			syslogLines, syslogOK = lines, true
			missing = missingSyslog(syslogLines)
			if len(missing) == 0 {
				break
			}
		} else if !syslogConfigured && !syslogOK {
			break
		}
		if !time.Now().Before(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if syslogOK || syslogConfigured {
		for _, l := range syslogLines {
			for _, marker := range fatalMarkers {
				if strings.Contains(l, marker) {
					tb.Errorf("fatal Perl filter error in syslog: %s", l)
				}
			}
		}
		for _, want := range missing {
			tb.Errorf("syslog lacks [%s] for rejected article %s", want.wantCode, want.id)
		}
	}
	if s.newsErrFile != "" {
		if lines, err := readRawSince(s.newsErrFile, s.newsErrOff); err == nil {
			for _, l := range lines {
				for _, marker := range fatalMarkers {
					if strings.Contains(l, marker) {
						tb.Errorf("fatal Perl filter error in %s: %s", s.newsErrFile, l)
					}
				}
			}
		}
	}
}

// msgID returns a unique synthetic Message-ID under e2e.invalid.
func msgID(tb testing.TB) string {
	name := strings.NewReplacer("/", ".", " ", "_").Replace(tb.Name())
	return fmt.Sprintf("<%s.%d.%d@%s>", name, time.Now().UnixNano(), idSeq.Add(1), PathHost)
}

func nowDate() string {
	return time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700")
}

// buildCustomArticle joins arbitrary header lines and a body with CRLF line ends.
func buildCustomArticle(headers []string, body string) string {
	var b strings.Builder
	for _, h := range headers {
		b.WriteString(strings.TrimRight(h, "\r\n"))
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	if body != "" && !strings.HasSuffix(body, "\n") {
		b.WriteString("\r\n")
	}
	return b.String()
}

// buildArticle builds a valid CRLF-terminated article with optional extra headers.
func buildArticle(id, newsgroups, subject string, extraHeaders []string, body string) string {
	var b strings.Builder
	b.WriteString("Path: peer.example!not-for-mail\r\n")
	b.WriteString("From: E2E Tester <tester@example.invalid>\r\n")
	b.WriteString("Newsgroups: " + newsgroups + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("Message-ID: " + id + "\r\n")
	b.WriteString("Date: " + nowDate() + "\r\n")
	for _, h := range extraHeaders {
		b.WriteString(strings.TrimRight(h, "\r\n"))
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\r\n") {
		if strings.HasSuffix(body, "\n") {
			// Caller intentionally supplied LF; leave as-is for wireRaw to normalize.
		} else if body != "" {
			b.WriteString("\r\n")
		}
	}
	return b.String()
}

// loadFixture reads testdata/<name>, replaces @MSGID@, @DATE@, and optional pairs,
// and normalizes line endings to CRLF.
func loadFixture(tb testing.TB, name, id string, extra ...string) string {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		tb.Fatalf("read fixture %s: %v", name, err)
	}
	pairs := append([]string{"@MSGID@", id, "@DATE@", nowDate()}, extra...)
	s := strings.NewReplacer(pairs...).Replace(string(b))
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// wireRaw dot-stuffs a CRLF-delimited article and appends the NNTP "." terminator.
func wireRaw(raw string) string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(raw, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	var b strings.Builder
	for _, l := range lines {
		if strings.HasPrefix(l, ".") {
			b.WriteByte('.')
		}
		b.WriteString(l)
		b.WriteString("\r\n")
	}
	b.WriteString(".\r\n")
	return b.String()
}
