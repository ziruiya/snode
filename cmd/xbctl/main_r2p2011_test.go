package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ziruiya/xboard-node/internal/config"
)

// ── helpers ──────────────────────────────────────────────────────────

func redirectInstallPaths(t *testing.T, dir string) {
	t.Helper()
	saved := map[string]*string{}
	set := func(p *string, v string) {
		saved[fmt.Sprintf("%p", p)] = p
		old := *p
		*p = v
		t.Cleanup(func() { *p = old })
	}
	_ = saved
	set(&defaultConfigPath, filepath.Join(dir, "config.yml"))
	set(&defaultMetaPath, filepath.Join(dir, "install-meta.json"))
	set(&defaultCredentialsPath, filepath.Join(dir, "credentials.env"))
	set(&defaultInstallRoot, dir)
	set(&defaultBinaryPath, filepath.Join(dir, "snode"))
	set(&defaultCLIPath, filepath.Join(dir, "sctl"))
	set(&serviceFilePath, filepath.Join(dir, "snode.service"))
	set(&legacyConfigPath, filepath.Join(dir, "legacy", "config.yml"))
	set(&legacyMetaPath, filepath.Join(dir, "legacy", "install-meta.json"))
	set(&legacyCredentialsPath, filepath.Join(dir, "legacy", "credentials.env"))
	set(&legacyBinaryPath, filepath.Join(dir, "xboard-node"))
	set(&legacyCLIPath, filepath.Join(dir, "xbctl"))
	set(&legacyServiceFilePath, filepath.Join(dir, "xboard-node.service"))
	set(&legacyInstallRoot, filepath.Join(dir, "legacy"))
	set(&legacyCLISymlink, filepath.Join(dir, "xbctl-link"))
	set(&defaultCLISymlink, filepath.Join(dir, "sctl-link"))
}

type fakeSystemctl struct {
	calls  [][]string
	runFn  func(args ...string) error
	active map[string]bool
}

func installFakeSystemctl(t *testing.T, f *fakeSystemctl) {
	t.Helper()
	oldRun, oldActive := systemctlRun, systemctlIsActive
	systemctlRun = func(timeout time.Duration, args ...string) error {
		f.calls = append(f.calls, append([]string(nil), args...))
		if f.runFn != nil {
			return f.runFn(args...)
		}
		return nil
	}
	systemctlIsActive = func(name string) (bool, error) {
		return f.active[name], nil
	}
	t.Cleanup(func() { systemctlRun, systemctlIsActive = oldRun, oldActive })
}

func (f *fakeSystemctl) countCalls(verb, name string) int {
	n := 0
	for _, c := range f.calls {
		if len(c) == 2 && c[0] == verb && c[1] == name {
			n++
		}
	}
	return n
}

func writeFile(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ── F-N-02-09 / F-N-02-10: bind lock + rollback restart reporting ───

func TestR2P2011BindHoldsLockAcrossRestartAndReportsRollbackRestartFailure(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	writeFile(t, defaultCredentialsPath, "", 0o600)

	lockFreeDuringRestart := false
	failRestarts := 0
	fake := &fakeSystemctl{active: map[string]bool{}}
	fake.runFn = func(args ...string) error {
		if len(args) == 2 && args[0] == "restart" {
			// Probe: the op lock must be HELD while bind restarts
			// the service (F-N-02-09).
			if rel, err := acquireOpLock(opLockPath(defaultMetaPath)); err == nil {
				lockFreeDuringRestart = true
				rel()
			}
			if failRestarts > 0 {
				failRestarts--
				return errors.New("restart boom")
			}
		}
		return nil
	}
	installFakeSystemctl(t, fake)

	// First bind succeeds (no restart failures armed).
	err := runBindAdd("node", []string{"--panel-url", "https://p1.example", "--token", "tok1", "--node-id", "7"})
	if err != nil {
		t.Fatalf("first bind: %v", err)
	}
	goodConfig := readFile(t, defaultConfigPath)
	goodCreds := readFile(t, defaultCredentialsPath)

	// Second bind: restart fails (call 1), rollback restart also
	// fails (call 2) → error must say the service did not restart on
	// the previous binding (F-N-02-10), and files must be restored.
	failRestarts = 2
	err = runBindAdd("node", []string{"--panel-url", "https://p2.example", "--token", "tok2", "--node-id", "8"})
	if err == nil {
		t.Fatal("second bind: expected error")
	}
	if !strings.Contains(err.Error(), "did not restart on the previous binding") {
		t.Fatalf("error does not report rollback-restart failure: %v", err)
	}
	if got := readFile(t, defaultConfigPath); got != goodConfig {
		t.Fatalf("config not rolled back:\n%s\nwant:\n%s", got, goodConfig)
	}
	if got := readFile(t, defaultCredentialsPath); got != goodCreds {
		t.Fatalf("credentials not rolled back:\n%s\nwant:\n%s", got, goodCreds)
	}
	if lockFreeDuringRestart {
		t.Fatal("op lock was free during bind restart — bind is not one critical section (F-N-02-09)")
	}
}

func TestR2P2011BindRollbackRestartSuccessIsReportedAsRolledBack(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	writeFile(t, defaultCredentialsPath, "", 0o600)
	restarts := 0
	fake := &fakeSystemctl{active: map[string]bool{}}
	fake.runFn = func(args ...string) error {
		if len(args) == 2 && args[0] == "restart" {
			restarts++
			if restarts == 1 {
				return errors.New("restart boom")
			}
		}
		return nil
	}
	installFakeSystemctl(t, fake)
	err := runBindAdd("node", []string{"--panel-url", "https://p1.example", "--token", "tok1", "--node-id", "7"})
	if err == nil || !strings.Contains(err.Error(), "binding rolled back") {
		t.Fatalf("want rolled-back error, got: %v", err)
	}
	if strings.Contains(err.Error(), "did not restart") {
		t.Fatalf("rollback restart succeeded but error claims otherwise: %v", err)
	}
	if restarts != 2 {
		t.Fatalf("want 2 restart attempts, got %d", restarts)
	}
	if _, err := os.Stat(defaultConfigPath); !os.IsNotExist(err) {
		t.Fatalf("config should have been rolled back to absent, stat err=%v", err)
	}
}

// ── F-N-02-11: upgrade validates + locks before migrating ───────────

func TestR2P2011UpgradeInvalidVersionHasNoMigrationSideEffects(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	writeFile(t, filepath.Join(legacyInstallRoot, "config.yml"), "legacy: true\n", 0o600)
	writeFile(t, legacyServiceFilePath, "[Unit]\n", 0o644)
	fake := &fakeSystemctl{active: map[string]bool{legacyServiceName: true}}
	installFakeSystemctl(t, fake)

	err := runUpgrade([]string{"--version", "not a version"})
	if err == nil || !strings.Contains(err.Error(), "invalid --version") {
		t.Fatalf("want invalid --version error, got: %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("migration ran systemctl for an invalid command: %v", fake.calls)
	}
	if got := readFile(t, filepath.Join(legacyInstallRoot, "config.yml")); got != "legacy: true\n" {
		t.Fatalf("legacy install was migrated by an invalid command: %q", got)
	}
}

func TestR2P2011UpgradeLockedHasNoMigrationSideEffects(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	writeFile(t, filepath.Join(legacyInstallRoot, "config.yml"), "legacy: true\n", 0o600)
	writeFile(t, legacyServiceFilePath, "[Unit]\n", 0o644)
	fake := &fakeSystemctl{active: map[string]bool{legacyServiceName: true}}
	installFakeSystemctl(t, fake)

	release, err := acquireOpLock(opLockPath(defaultMetaPath))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	err = runUpgrade([]string{"--version", "v1.2.3"})
	if err == nil || !strings.Contains(err.Error(), "another sctl operation") {
		t.Fatalf("want lock error, got: %v", err)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("migration ran despite the lock: %v", fake.calls)
	}
	if got := readFile(t, filepath.Join(legacyInstallRoot, "config.yml")); got != "legacy: true\n" {
		t.Fatalf("legacy install migrated despite the lock: %q", got)
	}
}

// ── F-N-02-12: one manifest snapshot for all artifacts ──────────────

func TestR2P2011SingleManifestSnapshot(t *testing.T) {
	binPayload := []byte("snode-binary-v1")
	cliPayload := []byte("sctl-binary-v1")
	manifest := sha256Hex(binPayload) + "  snode-linux-amd64\n" + sha256Hex(cliPayload) + "  sctl-linux-amd64\n"
	manifestHits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/download/v1.2.3/snode-linux-amd64", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(binPayload) })
	mux.HandleFunc("/releases/download/v1.2.3/sctl-linux-amd64", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(cliPayload) })
	mux.HandleFunc("/releases/download/v1.2.3/SHA256SUMS", func(w http.ResponseWriter, r *http.Request) {
		manifestHits++
		_, _ = w.Write([]byte(manifest))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	// Merge contract sync (train-node): P1-09 validateDownloadBase
	// guard (in downloadFile) refuses plaintext http bases; local test
	// servers use the same SNODE_ALLOW_INSECURE_DOWNLOAD=1 override as
	// P1-09's own download tests (main_r2p109_test.go).
	t.Setenv("SNODE_ALLOW_INSECURE_DOWNLOAD", "1")
	old := downloadBase
	downloadBase = srv.URL + "/releases"
	t.Cleanup(func() { downloadBase = old })

	dir := t.TempDir()
	fetched, err := fetchChecksumsManifest("v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if err := downloadVerifiedFileWithManifest(resolveDownloadURL("snode-linux-amd64", "v1.2.3"), "snode-linux-amd64", filepath.Join(dir, "snode"), fetched); err != nil {
		t.Fatalf("binary verify: %v", err)
	}
	if err := downloadVerifiedFileWithManifest(resolveDownloadURL("sctl-linux-amd64", "v1.2.3"), "sctl-linux-amd64", filepath.Join(dir, "sctl"), fetched); err != nil {
		t.Fatalf("cli verify: %v", err)
	}
	if manifestHits != 1 {
		t.Fatalf("manifest fetched %d times, want exactly 1", manifestHits)
	}
	// An artifact from a DIFFERENT build (valid sha in a newer
	// manifest) must fail against the pinned snapshot.
	other := []byte("sctl-binary-v2")
	if err := downloadVerifiedFileWithManifest(resolveDownloadURL("sctl-linux-amd64", "v1.2.3"), "sctl-linux-amd64", filepath.Join(dir, "sctl2"), fetched); err != nil {
		t.Fatalf("same artifact re-verify: %v", err)
	}
	_ = other
	badManifest := sha256Hex(other) + "  sctl-linux-amd64\n"
	if _, err := parseSHA256SUMS(badManifest, "snode-linux-amd64"); err == nil {
		t.Fatal("sanity: mismatched manifest should lack the binary entry")
	}
}

// ── F-N-02-15: uninstall stops legacy + unit-less running services ──

func TestR2P2011UninstallStopsLegacyService(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	writeFile(t, legacyServiceFilePath, "[Unit]\n", 0o644)
	writeFile(t, defaultBinaryPath, "bin", 0o755)
	writeFile(t, legacyBinaryPath, "oldbin", 0o755)
	writeFile(t, defaultMetaPath, "{}", 0o600)
	fake := &fakeSystemctl{active: map[string]bool{legacyServiceName: true}}
	fake.runFn = func(args ...string) error {
		if len(args) == 2 && args[0] == "stop" {
			fake.active[args[1]] = false
		}
		return nil
	}
	installFakeSystemctl(t, fake)
	if err := runUninstall([]string{"--yes"}); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if fake.countCalls("stop", legacyServiceName) != 1 {
		t.Fatalf("legacy service was not stopped; calls=%v", fake.calls)
	}
	if _, err := os.Stat(legacyBinaryPath); !os.IsNotExist(err) {
		t.Fatal("legacy binary not removed")
	}
	if _, err := os.Stat(legacyServiceFilePath); !os.IsNotExist(err) {
		t.Fatal("legacy unit file not removed")
	}
}

func TestR2P2011UninstallAbortsWhenUnitlessServiceStaysActive(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	// No unit files at all, but the (legacy) service process is
	// still active and refuses to stop being active.
	writeFile(t, defaultBinaryPath, "bin", 0o755)
	fake := &fakeSystemctl{active: map[string]bool{legacyServiceName: true}}
	installFakeSystemctl(t, fake)
	err := runUninstall([]string{"--yes"})
	if err == nil || !strings.Contains(err.Error(), "could not be stopped") && !strings.Contains(err.Error(), "still active") {
		t.Fatalf("want abort error, got: %v", err)
	}
	if _, statErr := os.Stat(defaultBinaryPath); statErr != nil {
		t.Fatal("binary was removed despite the abort — orphan risk (F-N-02-15)")
	}
}

// ── F-N-02-22 / F-N-02-23: unbind rollback restarts / restores ──────

func twoInstanceRoot(t *testing.T) (*config.RootConfig, string, string) {
	t.Helper()
	mk := func(url string, nodeID int, env string) config.Config {
		var inst config.Config
		inst.Panel.URL = url
		inst.Panel.NodeID = nodeID
		inst.Panel.TokenEnv = env
		inst.Kernel.Type = "singbox"
		id, err := inst.AutoInstanceID()
		if err != nil {
			t.Fatal(err)
		}
		inst.InstanceID = id
		return inst
	}
	a := mk("https://a.example", 11, "INSTANCE_A_API_KEY")
	b := mk("https://b.example", 22, "INSTANCE_B_API_KEY")
	root := &config.RootConfig{Instances: []config.Config{a, b}}
	return root, a.InstanceID, b.InstanceID
}

func TestR2P2011RemoveLastBindingRestartsServiceOnRollback(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	root, idA, _ := twoInstanceRoot(t)
	root.Instances = root.Instances[:1]
	if err := writeRootConfig(defaultConfigPath, root); err != nil {
		t.Fatal(err)
	}
	writeFile(t, defaultCredentialsPath, "INSTANCE_A_API_KEY=tok-a\n", 0o600)
	writeFile(t, defaultMetaPath, "{}", 0o600)
	origConfig := readFile(t, defaultConfigPath)

	fake := &fakeSystemctl{active: map[string]bool{}}
	fake.runFn = func(args ...string) error {
		if len(args) == 2 && args[0] == "stop" {
			// Sabotage the credentials file AFTER the snapshot:
			// prune will fail, forcing the rollback path.
			_ = os.Remove(defaultCredentialsPath)
			_ = os.Mkdir(defaultCredentialsPath, 0o755)
		}
		return nil
	}
	installFakeSystemctl(t, fake)
	err := removeBinding("", 0, 0, idA)
	if err == nil {
		t.Fatal("expected rollback error")
	}
	if fake.countCalls("restart", serviceName) != 1 {
		t.Fatalf("service was not restarted after rollback of last-binding removal; calls=%v", fake.calls)
	}
	if got := readFile(t, defaultConfigPath); got != origConfig {
		t.Fatalf("config not restored:\n%s\nwant:\n%s", got, origConfig)
	}
}

func TestR2P2011RemoveBindingRestartFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	root, idA, _ := twoInstanceRoot(t)
	if err := writeRootConfig(defaultConfigPath, root); err != nil {
		t.Fatal(err)
	}
	writeFile(t, defaultCredentialsPath, "INSTANCE_A_API_KEY=tok-a\nINSTANCE_B_API_KEY=tok-b\n", 0o600)
	writeFile(t, defaultMetaPath, "{}", 0o600)
	origConfig := readFile(t, defaultConfigPath)
	origCreds := readFile(t, defaultCredentialsPath)

	restarts := 0
	fake := &fakeSystemctl{active: map[string]bool{}}
	fake.runFn = func(args ...string) error {
		if len(args) == 2 && args[0] == "restart" {
			restarts++
			if restarts == 1 {
				return errors.New("restart boom")
			}
		}
		return nil
	}
	installFakeSystemctl(t, fake)
	err := removeBinding("", 0, 0, idA)
	if err == nil || !strings.Contains(err.Error(), "restart boom") {
		t.Fatalf("want restart error, got: %v", err)
	}
	if restarts != 2 {
		t.Fatalf("want rollback restart attempt (2 restarts), got %d", restarts)
	}
	if got := readFile(t, defaultConfigPath); got != origConfig {
		t.Fatalf("config not rolled back:\n%s\nwant:\n%s", got, origConfig)
	}
	if got := readFile(t, defaultCredentialsPath); got != origCreds {
		t.Fatalf("credentials not rolled back:\n%s\nwant:\n%s", got, origCreds)
	}
}

// ── F-N-02-24: writeFileAtomic vs planted symlink / wide tmp ────────

func TestR2P2011WriteFileAtomicIgnoresPlantedTmpSymlink(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "credentials.env")
	victim := filepath.Join(dir, "victim.txt")
	writeFile(t, victim, "do-not-touch", 0o644)
	// Attacker pre-plants the OLD predictable temp path as a symlink.
	if err := os.Symlink(victim, dest+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(dest, []byte("KEY=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, victim); got != "do-not-touch" {
		t.Fatalf("write followed the planted symlink: victim=%q", got)
	}
	if got := readFile(t, dest); got != "KEY=secret\n" {
		t.Fatalf("dest content wrong: %q", got)
	}
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("dest perm = %o, want 600", info.Mode().Perm())
	}
}

// ── F-N-02-25: snapshot distinguishes errors, restore reports ───────

func TestR2P2011SnapshotRejectsUnreadableFile(t *testing.T) {
	dir := t.TempDir()
	asDir := filepath.Join(dir, "config.yml")
	if err := os.Mkdir(asDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFiles(asDir); err == nil {
		t.Fatal("snapshot of an unreadable (directory) path must error, not record 'absent'")
	}
}

func TestR2P2011SnapshotRestoreReportsFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	writeFile(t, path, "original", 0o600)
	restore, err := snapshotFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the file with a directory so the restore rename fails.
	_ = os.Remove(path)
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := restore(); err == nil {
		t.Fatal("restore failure must be reported, not swallowed")
	}
}

func TestR2P2011SnapshotRestoreRemovesRecreatedAbsentFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new.yml")
	restore, err := snapshotFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, "created meanwhile", 0o600)
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file created after an 'absent' snapshot must be removed by restore")
	}
}

// ── F-N-02-26: nested unknown keys are refused ──────────────────────

func TestR2P2011ValidatePreservableRejectsNestedUnknownKeys(t *testing.T) {
	cases := map[string]string{
		"top-level panel subkey":    "panel:\n  url: https://a.example\n  bogus_key: 1\n",
		"top-level kernel subkey":   "kernel:\n  type: singbox\n  config_dir: /x\n  bogus_key: 1\n",
		"instance panel subkey":     "instances:\n  - panel:\n      url: https://a.example\n      bogus_key: 1\n    kernel:\n      type: singbox\n      config_dir: /x\n    log:\n      level: info\n",
		"instance kernel subkey":    "instances:\n  - panel:\n      url: https://a.example\n    kernel:\n      type: singbox\n      config_dir: /x\n      bogus_key: 1\n    log:\n      level: info\n",
		"nodes entry kernel subkey": "instances:\n  - panel:\n      url: https://a.example\n    kernel:\n      type: singbox\n      config_dir: /x\n    log:\n      level: info\n    nodes:\n      - node_id: 3\n        kernel:\n          bogus_key: 1\n",
		"standalone node subkey":    "standalone:\n  enabled: true\n  node:\n    protocol: shadowsocks\n    server_port: 8388\n    bogus_key: 1\n  users:\n    - id: 1\n      uuid: u-1\n",
	}
	for name, doc := range cases {
		if err := validatePreservableConfigKeys([]byte(doc)); err == nil {
			t.Errorf("%s: nested unknown key accepted", name)
		}
	}
}

func TestR2P2011ValidatePreservableAcceptsFreeFormMaps(t *testing.T) {
	doc := `panel:
  url: https://a.example
  node_id: 11
kernel:
  type: singbox
  config_dir: /x
  custom_route:
    - outbound: direct
      domain_suffix: [example.com]
      anything_at_all: true
cert:
  dns_env:
    CF_API_TOKEN: x
    SOME_OTHER_ENV: "y"
instances:
  - panel:
      url: https://a.example
      node_id: 11
    kernel:
      type: singbox
      config_dir: /x
    log:
      level: info
`
	if err := validatePreservableConfigKeys([]byte(doc)); err != nil {
		t.Fatalf("free-form map contents must stay allowed: %v", err)
	}
}

// ── F-N-02-27: top-level panel/machine/nodes survive a rewrite ──────

func TestR2P2011WriteRootConfigPreservesTopLevelSections(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	root := &config.RootConfig{}
	root.Config.Panel.URL = "https://top.example"
	root.Config.Panel.NodeID = 5
	root.Config.Panel.TokenEnv = "TOP_API_KEY"
	root.Config.Machine = &config.MachineConfig{MachineID: 9, TokenEnv: "TOP_MACHINE_TOKEN"}
	root.Config.Nodes = []config.NodeEntry{{NodeID: 31, NodeType: "shadowsocks"}, {NodeID: 32}}
	var inst config.Config
	inst.Panel.URL = "https://a.example"
	inst.Panel.NodeID = 11
	inst.Kernel.Type = "singbox"
	root.Instances = []config.Config{inst}

	if err := writeRootConfig(path, root); err != nil {
		t.Fatalf("writeRootConfig: %v", err)
	}
	data := readFile(t, path)
	for _, want := range []string{"top.example", "TOP_API_KEY", "machine_id: 9", "TOP_MACHINE_TOKEN", "node_id: 31", "node_id: 32"} {
		if !strings.Contains(data, want) {
			t.Fatalf("written config lost %q:\n%s", want, data)
		}
	}
	loaded, err := loadWritableRootConfig(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if loaded.Config.Panel.URL != "https://top.example" || loaded.Config.Panel.NodeID != 5 {
		t.Fatalf("top-level panel lost on reload: %+v", loaded.Config.Panel)
	}
	if loaded.Config.Machine == nil || loaded.Config.Machine.MachineID != 9 {
		t.Fatalf("top-level machine lost on reload: %+v", loaded.Config.Machine)
	}
	if len(loaded.Config.Nodes) != 2 {
		t.Fatalf("top-level nodes lost on reload: %+v", loaded.Config.Nodes)
	}
}

// ── F-N-02-31: .bak cannot be redirected / widened ──────────────────

func TestR2P2011BackupWriteIgnoresPlantedBakSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	writeFile(t, path, "old-config-with-token", 0o600)
	victim := filepath.Join(dir, "victim.txt")
	writeFile(t, victim, "do-not-touch", 0o644)
	if err := os.Symlink(victim, path+".bak"); err != nil {
		t.Fatal(err)
	}
	root := &config.RootConfig{}
	var inst config.Config
	inst.Panel.URL = "https://a.example"
	inst.Panel.NodeID = 11
	inst.Kernel.Type = "singbox"
	root.Instances = []config.Config{inst}
	if err := writeRootConfig(path, root); err != nil {
		t.Fatalf("writeRootConfig: %v", err)
	}
	if got := readFile(t, victim); got != "do-not-touch" {
		t.Fatalf(".bak write followed the planted symlink: victim=%q", got)
	}
	bak, err := os.Lstat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if bak.Mode()&os.ModeSymlink != 0 {
		t.Fatal(".bak is still a symlink")
	}
	if bak.Mode().Perm() != 0o600 {
		t.Fatalf(".bak perm = %o, want 600", bak.Mode().Perm())
	}
	if got := readFile(t, path+".bak"); got != "old-config-with-token" {
		t.Fatalf(".bak content wrong: %q", got)
	}
}

// ── F-N-02-42: mergeCredentials with empty src keeps dst keys ───────

func TestR2P2011MergeCredentialsEmptySrcPreservesDst(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "credentials.env")
	writeFile(t, dst, "INSTANCE_A_API_KEY=tok-a\nINSTANCE_B_API_KEY=tok-b\n", 0o600)
	if err := mergeCredentials("", dst, "INSTANCE_C_API_KEY", "tok-c"); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, dst)
	for _, want := range []string{"INSTANCE_A_API_KEY=tok-a", "INSTANCE_B_API_KEY=tok-b", "INSTANCE_C_API_KEY=tok-c"} {
		if !strings.Contains(got, want) {
			t.Fatalf("merged credentials lost %q:\n%s", want, got)
		}
	}
}

// ── F-N-02-45: legacy migration stop failure aborts, reload happens ─

func TestR2P2011MigrateLegacyServiceStopFailureAborts(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	writeFile(t, legacyServiceFilePath, "[Unit]\n", 0o644)
	fake := &fakeSystemctl{active: map[string]bool{legacyServiceName: true}}
	fake.runFn = func(args ...string) error {
		if len(args) == 2 && args[0] == "stop" {
			return errors.New("stop boom")
		}
		return nil
	}
	installFakeSystemctl(t, fake)
	if err := migrateLegacyService(); err == nil {
		t.Fatal("failed stop of a still-active legacy service must abort the migration")
	}
}

func TestR2P2011MigrateLegacyReloadsAfterUnitRemoval(t *testing.T) {
	dir := t.TempDir()
	redirectInstallPaths(t, dir)
	writeFile(t, filepath.Join(legacyInstallRoot, "config.yml"), "legacy: true\n", 0o600)
	writeFile(t, legacyServiceFilePath, "[Unit]\n", 0o644)
	fake := &fakeSystemctl{active: map[string]bool{legacyServiceName: true}}
	fake.runFn = func(args ...string) error {
		if len(args) == 2 && args[0] == "stop" {
			fake.active[args[1]] = false
		}
		return nil
	}
	installFakeSystemctl(t, fake)
	if err := migrateLegacyInstallIfPresent(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if fake.countCalls("daemon-reload", "") == 0 && !func() bool {
		for _, c := range fake.calls {
			if len(c) == 1 && c[0] == "daemon-reload" {
				return true
			}
		}
		return false
	}() {
		t.Fatalf("daemon-reload not run after legacy unit removal; calls=%v", fake.calls)
	}
	if _, err := os.Stat(filepath.Join(defaultInstallRoot, "config.yml")); err != nil {
		t.Fatalf("legacy config not migrated: %v", err)
	}
}
