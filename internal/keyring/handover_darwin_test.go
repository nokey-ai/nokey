//go:build darwin

package keyring

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	gokeychain "github.com/byteness/go-keychain"
)

const (
	// A signature the test binary doesn't have, as Developer ID is one the
	// releases before it don't have.
	successorRequirement = `identifier "com.example.successor" and anchor apple generic`
	successorPartition   = "teamid:EXAMPLE123"
)

// newHandoverKeychain creates a throwaway keychain whose items the test
// binary can read without a prompt, as a release reads the items it wrote.
// Their partition lists also hold otherBuild.
func newHandoverKeychain(t *testing.T, accounts ...string) string {
	t.Helper()
	build, err := runningBuild()
	if err != nil {
		t.Skipf("test binary has no code signature: %v", err)
	}
	return newPartitionedKeychain(t, build.partition+","+otherBuild, accounts...)
}

// addItemThatAsks adds an item that trusts no application, so macOS asks
// on every read.
func addItemThatAsks(t *testing.T, path, account string) {
	t.Helper()
	item := gokeychain.NewItem()
	item.SetSecClass(gokeychain.SecClassGenericPassword)
	item.SetService(testService)
	item.SetAccount(account)
	item.SetData([]byte("value-" + account))
	item.UseKeychain(gokeychain.NewWithPath(path))
	item.SetAccess(&gokeychain.Access{Label: account, TrustedApplications: []string{}})
	if err := gokeychain.AddItem(item); err != nil {
		t.Fatalf("add %s: %v", account, err)
	}
}

// addItemOfAnotherProgram adds an item that trusts /usr/bin/true and not
// the test binary. /usr/bin/security writes it, because the keychain
// library puts the calling program on every list of trusted applications.
func addItemOfAnotherProgram(t *testing.T, path, account string) {
	t.Helper()
	out, err := exec.Command("/usr/bin/security", "add-generic-password", "-s", testService, "-a", account, "-w", "value-"+account, "-T", "/usr/bin/true", path).CombinedOutput()
	if err != nil {
		t.Skipf("security add-generic-password: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if err := readWithoutPrompt(path, testService, account); err == nil {
		t.Fatalf("read of %s succeeded although it doesn't trust the test binary; this test proves nothing", account)
	}
}

// accountsIn lists a keychain's accounts, as the keyring library does for
// nokey.
func accountsIn(path string) func() ([]string, error) {
	return func() ([]string, error) {
		query := gokeychain.NewItem()
		query.SetSecClass(gokeychain.SecClassGenericPassword)
		query.SetService(testService)
		query.SetMatchLimit(gokeychain.MatchLimitAll)
		query.SetReturnAttributes(true)
		query.SetMatchSearchList(gokeychain.NewWithPath(path))
		results, err := gokeychain.QueryItem(query)
		if err != nil {
			return nil, err
		}
		accounts := make([]string, 0, len(results))
		for _, r := range results {
			accounts = append(accounts, r.Account)
		}
		slices.Sort(accounts)
		return accounts, nil
	}
}

func noPassphrase(t *testing.T) func(string) ([]byte, error) {
	return func(string) ([]byte, error) {
		t.Error("passphrase fetched although there is nothing to change")
		return nil, errors.New("unexpected")
	}
}

// wantHandedOver checks that an item kept its value, trusts the successor
// and has the given partitions.
func wantHandedOver(t *testing.T, path, account string, partitions ...string) {
	t.Helper()
	value, err := readSilently(path, testService, account)
	if err != nil {
		t.Errorf("read %s: %v", account, err)
	} else if string(value) != "value-"+account {
		t.Errorf("%s = %q, want %q", account, value, "value-"+account)
	}
	if got := trustOf(t, path, account); got != trustHas {
		t.Errorf("trust status of %s = %d, want %d (trusts the successor)", account, got, trustHas)
	}
	for _, p := range partitions {
		missing, err := partitionMissing(path, testService, account, p)
		if err != nil {
			t.Fatal(err)
		}
		if missing {
			t.Errorf("%s has no partition %s", account, p)
		}
	}
}

func trustOf(t *testing.T, path, account string) int {
	t.Helper()
	self, err := selfRequirement()
	if err != nil {
		t.Fatal(err)
	}
	want, err := canonicalRequirement(successorRequirement)
	if err != nil {
		t.Fatal(err)
	}
	state, err := trustStatus(path, testService, account, self, want)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func wantAccounts(t *testing.T, path string, want ...string) {
	t.Helper()
	got, err := accountsIn(path)()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("accounts = %v, want %v", got, want)
	}
}

func TestRequirementsCompile(t *testing.T) {
	for name, text := range map[string]string{
		"Developer ID":        developerIDRequirement,
		"release certificate": releaseCertRequirement,
	} {
		if _, err := canonicalRequirement(text); err != nil {
			t.Errorf("%s requirement: %v", name, err)
		}
	}
}

func TestSelfMeets(t *testing.T) {
	self, err := selfRequirement()
	if err != nil {
		t.Skipf("test binary has no code signature: %v", err)
	}
	if ok, err := selfMeets(self); err != nil || !ok {
		t.Errorf("selfMeets(own requirement %q) = %v, %v; want true", self, ok, err)
	}
	if ok, err := selfMeets(releaseCertRequirement); err != nil || ok {
		t.Errorf("selfMeets(release certificate) = %v, %v; want false for a test binary", ok, err)
	}
}

func TestHandOverToDeveloperID_OnlyFromReleaseBuilds(t *testing.T) {
	n, err := handOverToDeveloperID(filepath.Join(t.TempDir(), "none.keychain-db"), testService, func() ([]string, error) {
		t.Error("keychain listed by a build that isn't signed with the release certificate")
		return nil, nil
	})
	if err != nil || n != 0 {
		t.Errorf("handOverToDeveloperID = %d, %v; want 0, nil", n, err)
	}
}

func TestHandOver_TrustsSuccessor(t *testing.T) {
	path := newHandoverKeychain(t, "A", "B")
	build, _ := runningBuild()
	self := build.partition
	if got := trustOf(t, path, "A"); got != trustLacks {
		t.Fatalf("trust status of A before = %d, want %d (trusts this build only)", got, trustLacks)
	}

	n, err := handOver(path, testService, accountsIn(path), successorRequirement, successorPartition, testPassphrase)
	if err != nil {
		t.Fatalf("handOver: %v", err)
	}
	if n != 2 {
		t.Errorf("handOver changed %d items, want 2", n)
	}
	for _, acct := range []string{"A", "B"} {
		wantHandedOver(t, path, acct, successorPartition, self, otherBuild)
	}
	wantAccounts(t, path, "A", "B")

	n, err = handOver(path, testService, accountsIn(path), successorRequirement, successorPartition, noPassphrase(t))
	if err != nil || n != 0 {
		t.Errorf("second handOver = %d, %v; want 0, nil", n, err)
	}
}

func TestHandOver_LeavesItemsThisBuildCannotRead(t *testing.T) {
	path := newHandoverKeychain(t, "A")
	addItemThatAsks(t, path, "ASK")
	addItemOfAnotherProgram(t, path, "OTHER")

	n, err := handOver(path, testService, accountsIn(path), successorRequirement, successorPartition, testPassphrase)
	if err != nil {
		t.Fatalf("handOver: %v", err)
	}
	if n != 1 {
		t.Errorf("handOver changed %d items, want 1", n)
	}
	wantHandedOver(t, path, "A", successorPartition)
	for _, acct := range []string{"ASK", "OTHER"} {
		if got := trustOf(t, path, acct); got != trustLeave {
			t.Errorf("trust status of %s = %d, want %d (left alone)", acct, got, trustLeave)
		}
	}
	wantAccounts(t, path, "A", "ASK", "OTHER")
}

func TestHandOver_FinishesInterruptedPass(t *testing.T) {
	path := newHandoverKeychain(t, "A")
	// As a pass leaves things when it stops before deleting A.
	if err := addItem(path, testService, stagedPrefix+"A", []byte("value-A"), ""); err != nil {
		t.Fatal(err)
	}
	// As it leaves them when it stops after deleting B: the copy is all
	// that is left, and it carries B's partition list.
	if err := addItem(path, testService, stagedPrefix+"B", []byte("value-B"), ""); err != nil {
		t.Fatal(err)
	}
	if err := addPartition(path, testService, stagedPrefix+"B", otherBuild, []byte(testKeychainPassword)); err != nil {
		t.Fatal(err)
	}

	n, err := handOver(path, testService, accountsIn(path), successorRequirement, successorPartition, testPassphrase)
	if err != nil {
		t.Fatalf("handOver: %v", err)
	}
	if n != 2 {
		t.Errorf("handOver changed %d items, want 2", n)
	}
	wantHandedOver(t, path, "A", successorPartition, otherBuild)
	wantHandedOver(t, path, "B", successorPartition, otherBuild)
	wantAccounts(t, path, "A", "B")
}

func TestHandOver_RestoresPartitionAfterAWrite(t *testing.T) {
	path := newHandoverKeychain(t, "A")
	if _, err := handOver(path, testService, accountsIn(path), successorRequirement, successorPartition, testPassphrase); err != nil {
		t.Fatalf("handOver: %v", err)
	}
	// A write by another build leaves its own partition only.
	build, _ := runningBuild()
	out, err := exec.Command("/usr/bin/security", "set-generic-password-partition-list", "-S", build.partition, "-k", testKeychainPassword, "-s", testService, "-a", "A", path).CombinedOutput()
	if err != nil {
		t.Skipf("security set-generic-password-partition-list: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if missing, err := partitionMissing(path, testService, "A", successorPartition); err != nil || !missing {
		t.Fatalf("partition still present after the reset (missing = %v, err = %v); this test proves nothing", missing, err)
	}

	n, err := handOver(path, testService, accountsIn(path), successorRequirement, successorPartition, testPassphrase)
	if err != nil || n != 1 {
		t.Errorf("handOver = %d, %v; want 1, nil", n, err)
	}
	wantHandedOver(t, path, "A", successorPartition, build.partition)
}

func TestHandOver_NoPassphraseLeavesItems(t *testing.T) {
	path := newHandoverKeychain(t, "A")
	n, err := handOver(path, testService, accountsIn(path), successorRequirement, successorPartition, func(string) ([]byte, error) {
		return nil, errors.New("no Touch ID item")
	})
	if err != nil || n != 0 {
		t.Errorf("handOver = %d, %v; want 0, nil", n, err)
	}
	if got := trustOf(t, path, "A"); got != trustLacks {
		t.Errorf("trust status of A = %d, want %d (unchanged)", got, trustLacks)
	}
	wantAccounts(t, path, "A")
}

func TestHandOver_WrongPasswordLeavesItems(t *testing.T) {
	path := newHandoverKeychain(t, "A")
	_, err := handOver(path, testService, accountsIn(path), successorRequirement, successorPartition, func(string) ([]byte, error) {
		return []byte("wrong"), nil
	})
	if err == nil {
		t.Fatal("handOver succeeded with the wrong keychain password")
	}
	if got := trustOf(t, path, "A"); got != trustLacks {
		t.Errorf("trust status of A = %d, want %d (unchanged)", got, trustLacks)
	}
	value, err := readSilently(path, testService, "A")
	if err != nil || string(value) != "value-A" {
		t.Errorf("A = %q, %v; want its value unchanged", value, err)
	}
	wantAccounts(t, path, "A")
}

func TestAwaitHandover_WaitsForRunningPass(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.keychain-db")
	// No pass has run: nothing to wait for.
	awaitHandover(path)

	unlock, err := lockHandover(path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		awaitHandover(path)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("awaitHandover returned while another pass held the lock")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("awaitHandover still waiting after the lock was released")
	}
}

// addItemAnyAppReads adds an item that any application may read.
func addItemAnyAppReads(t *testing.T, path, account string) {
	t.Helper()
	out, err := exec.Command("/usr/bin/security", "add-generic-password", "-s", testService, "-a", account, "-w", "value-"+account, "-A", path).CombinedOutput()
	if err != nil {
		t.Skipf("security add-generic-password: %v (%s)", err, strings.TrimSpace(string(out)))
	}
}

func TestUntrustedItems_CountsItemsThatWillPrompt(t *testing.T) {
	path := newHandoverKeychain(t, "A", "B", migratedToDedicatedKey)
	addItemThatAsks(t, path, "C")
	addItemAnyAppReads(t, path, "D")
	accounts, err := accountsIn(path)()
	if err != nil {
		t.Fatal(err)
	}

	// A and B trust only this build, and C trusts nothing. The marker is
	// left out and D lets anyone read it.
	if n, err := untrustedItems(path, testService, accounts, successorRequirement); err != nil || n != 3 {
		t.Errorf("untrustedItems before the handover = %d, %v; want 3, nil", n, err)
	}

	if _, err := handOver(path, testService, accountsIn(path), successorRequirement, successorPartition, testPassphrase); err != nil {
		t.Fatalf("handOver: %v", err)
	}
	if accounts, err = accountsIn(path)(); err != nil {
		t.Fatal(err)
	}
	if n, err := untrustedItems(path, testService, accounts, successorRequirement); err != nil || n != 1 {
		t.Errorf("untrustedItems after the handover = %d, %v; want 1 (C), nil", n, err)
	}
}

func TestWarnBeforePrompts_OnlyInDeveloperIDBuilds(t *testing.T) {
	var out bytes.Buffer
	warnOut = &out
	t.Cleanup(func() { warnOut = os.Stderr })
	path := newHandoverKeychain(t, "A")
	n, err := warnBeforePrompts(path, testService, []string{"A"})
	if err != nil || n != 0 || out.Len() != 0 {
		t.Errorf("warnBeforePrompts in a test build = %d, %v, %q; want 0, nil and no output", n, err, out.String())
	}
}

func TestWriteBeforePromptsWarning(t *testing.T) {
	for _, tc := range []struct {
		name                string
		bridge, interactive bool
		want, notWant       []string
	}{
		{
			name: "Touch ID set up, terminal", bridge: true, interactive: true,
			want: []string{"3 keychain item(s)", "Always Allow", "run nokey 0.11.4 once", "/download/v0.11.4/nokey_0.11.4_darwin_arm64.tar.gz", "export > /dev/null", "Press Enter"},
		},
		{
			name: "no Touch ID", bridge: false, interactive: true,
			want:    []string{"3 keychain item(s)", "Always Allow", "Press Enter"},
			notWant: []string{"0.11.4", "curl"},
		},
		{
			name: "not a terminal", bridge: true, interactive: false,
			want:    []string{"run nokey 0.11.4 once"},
			notWant: []string{"Press Enter"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			writeBeforePromptsWarning(&out, 3, tc.bridge, "arm64", tc.interactive)
			for _, s := range tc.want {
				if !strings.Contains(out.String(), s) {
					t.Errorf("warning lacks %q:\n%s", s, out.String())
				}
			}
			for _, s := range tc.notWant {
				if strings.Contains(out.String(), s) {
					t.Errorf("warning has %q:\n%s", s, out.String())
				}
			}
		})
	}
}

func TestHasLoginItem_Missing(t *testing.T) {
	found, err := hasLoginItem("nokey-test-no-such-service", "no-such-account")
	if err != nil {
		t.Skipf("keychain search list unavailable: %v", err)
	}
	if found {
		t.Error("hasLoginItem found an item that doesn't exist")
	}
}
