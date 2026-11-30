//go:build darwin

package keyring

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

// Both calls are declared in Apple's private SecTrustedApplicationPriv.h
// and exported by Security.framework; /usr/bin/security uses the second to
// print an item's access list. They are looked up at run time, so a macOS
// release without them turns the handover off instead of stopping nokey
// from starting.
typedef OSStatus (*nkh_app_from_requirement_fn)(const char *description, SecRequirementRef requirement, SecTrustedApplicationRef *app);
typedef OSStatus (*nkh_app_requirement_fn)(SecTrustedApplicationRef app, SecRequirementRef *requirement);

static nkh_app_from_requirement_fn nkh_app_from_requirement(void) {
	return (nkh_app_from_requirement_fn)dlsym(RTLD_DEFAULT, "SecTrustedApplicationCreateFromRequirement");
}

static nkh_app_requirement_fn nkh_app_requirement(void) {
	return (nkh_app_requirement_fn)dlsym(RTLD_DEFAULT, "SecTrustedApplicationCopyRequirement");
}

static int nkh_available(void) {
	return nkh_app_from_requirement() != NULL && nkh_app_requirement() != NULL;
}

static OSStatus nkh_compile(const char *text, SecRequirementRef *req) {
	CFStringRef cf = CFStringCreateWithCString(NULL, text, kCFStringEncodingUTF8);
	if (cf == NULL) return errSecAllocate;
	OSStatus s = SecRequirementCreateWithString(cf, kSecCSDefaultFlags, req);
	CFRelease(cf);
	return s;
}

// nkh_requirement_text writes a requirement in the form macOS prints it.
static OSStatus nkh_requirement_text(SecRequirementRef req, char *out, size_t outLen) {
	CFStringRef text = NULL;
	OSStatus s = SecRequirementCopyString(req, kSecCSDefaultFlags, &text);
	if (s != errSecSuccess) return s;
	if (!CFStringGetCString(text, out, (CFIndex)outLen, kCFStringEncodingUTF8)) s = errSecBufferTooSmall;
	CFRelease(text);
	return s;
}

// nkh_canonical rewrites requirement text in the form macOS prints it, so
// that two requirements can be compared as text.
static OSStatus nkh_canonical(const char *text, char *out, size_t outLen) {
	SecRequirementRef req = NULL;
	OSStatus s = nkh_compile(text, &req);
	if (s != errSecSuccess) return s;
	s = nkh_requirement_text(req, out, outLen);
	CFRelease(req);
	return s;
}

// nkh_self_requirement writes the running binary's designated requirement:
// what macOS records for it in an item's list of trusted applications.
static OSStatus nkh_self_requirement(char *out, size_t outLen) {
	SecCodeRef code = NULL;
	SecStaticCodeRef staticCode = NULL;
	SecRequirementRef req = NULL;
	OSStatus s = SecCodeCopySelf(kSecCSDefaultFlags, &code);
	if (s == errSecSuccess) s = SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &staticCode);
	if (s == errSecSuccess) s = SecCodeCopyDesignatedRequirement(staticCode, kSecCSDefaultFlags, &req);
	if (s == errSecSuccess) s = nkh_requirement_text(req, out, outLen);
	if (req) CFRelease(req);
	if (staticCode) CFRelease(staticCode);
	if (code) CFRelease(code);
	return s;
}

// nkh_self_meets sets *meets when the running binary's code signature
// meets the requirement text.
static OSStatus nkh_self_meets(const char *text, int *meets) {
	*meets = 0;
	SecRequirementRef req = NULL;
	SecCodeRef code = NULL;
	OSStatus s = nkh_compile(text, &req);
	if (s == errSecSuccess) s = SecCodeCopySelf(kSecCSDefaultFlags, &code);
	if (s == errSecSuccess) *meets = SecCodeCheckValidity(code, kSecCSDefaultFlags, req) == errSecSuccess;
	if (code) CFRelease(code);
	if (req) CFRelease(req);
	return s;
}

// nkh_find finds an item without reading its data, so it never prompts.
static OSStatus nkh_find(const char *kcPath, const char *svc, const char *acct, SecKeychainItemRef *item) {
	SecKeychainRef kc = NULL;
	OSStatus s = SecKeychainOpen(kcPath, &kc);
	if (s != errSecSuccess) return s;
	s = SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, NULL, NULL, item);
	CFRelease(kc);
	return s;
}

// nkh_trust_status compares the applications an item trusts with two
// requirements in canonical text: self, the running binary's, and want,
// the one to add. It sets *state to
//   0  nothing to do: no application may read the item without the user's
//      consent, or the running binary isn't trusted and so can't read the
//      item to re-create it
//   1  the running binary is trusted and no entry has want
//   2  an entry has want
//   3  no entry has want, and any application may read the item
static OSStatus nkh_trust_status(const char *kcPath, const char *svc, const char *acct, const char *self, const char *want, int *state) {
	*state = 0;
	nkh_app_requirement_fn requirementOf = nkh_app_requirement();
	if (requirementOf == NULL) return errSecUnimplemented;
	SecKeychainItemRef item = NULL;
	OSStatus s = nkh_find(kcPath, svc, acct, &item);
	if (s != errSecSuccess) return s;
	SecAccessRef access = NULL;
	s = SecKeychainItemCopyAccess(item, &access);
	CFRelease(item);
	if (s != errSecSuccess) return s;

	int anyApp = 0, selfTrusted = 0, has = 0;
	CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationDecrypt);
	for (CFIndex i = 0; acls != NULL && i < CFArrayGetCount(acls); i++) {
		CFArrayRef apps = NULL;
		CFStringRef desc = NULL;
		SecKeychainPromptSelector sel;
		if (SecACLCopyContents((SecACLRef)CFArrayGetValueAtIndex(acls, i), &apps, &desc, &sel) != errSecSuccess) continue;
		if (apps == NULL) anyApp = 1;
		for (CFIndex j = 0; apps != NULL && j < CFArrayGetCount(apps); j++) {
			SecRequirementRef req = NULL;
			char text[1024];
			if (requirementOf((SecTrustedApplicationRef)CFArrayGetValueAtIndex(apps, j), &req) != errSecSuccess || req == NULL) continue;
			if (nkh_requirement_text(req, text, sizeof text) == errSecSuccess) {
				if (strcmp(text, self) == 0) selfTrusted = 1;
				if (strcmp(text, want) == 0) has = 1;
			}
			CFRelease(req);
		}
		if (apps) CFRelease(apps);
		if (desc) CFRelease(desc);
	}
	if (acls) CFRelease(acls);
	CFRelease(access);
	if (has) *state = 2;
	else if (anyApp) *state = 3;
	else if (selfTrusted) *state = 1;
	return errSecSuccess;
}

// nkh_read reads an item's data with user interaction turned off, so a
// read that macOS would ask the user about fails instead. The caller frees
// *data with SecKeychainItemFreeContent.
static OSStatus nkh_read(const char *kcPath, const char *svc, const char *acct, void **data, UInt32 *len) {
	SecKeychainRef kc = NULL;
	OSStatus s = SecKeychainOpen(kcPath, &kc);
	if (s != errSecSuccess) return s;
	Boolean prev = true;
	SecKeychainGetUserInteractionAllowed(&prev);
	SecKeychainSetUserInteractionAllowed(false);
	s = SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, len, data, NULL);
	SecKeychainSetUserInteractionAllowed(prev);
	CFRelease(kc);
	return s;
}

// nkh_add adds a generic password whose list of trusted applications holds
// the running binary and, when requirement isn't NULL, every program whose
// code signature meets that requirement text.
static OSStatus nkh_add(const char *kcPath, const char *svc, const char *acct, const char *label, const void *value, UInt32 valueLen, const char *requirement) {
	SecKeychainRef kc = NULL;
	SecTrustedApplicationRef self = NULL, other = NULL;
	SecRequirementRef req = NULL;
	SecAccessRef access = NULL;
	CFMutableArrayRef apps = NULL;
	CFStringRef cfSvc = NULL, cfAcct = NULL, cfLabel = NULL;
	CFDataRef data = NULL;
	CFDictionaryRef attrs = NULL;

	OSStatus s = SecTrustedApplicationCreateFromPath(NULL, &self);
	if (s == errSecSuccess && requirement != NULL) {
		nkh_app_from_requirement_fn fromRequirement = nkh_app_from_requirement();
		s = fromRequirement == NULL ? errSecUnimplemented : nkh_compile(requirement, &req);
		if (s == errSecSuccess) s = fromRequirement("nokey", req, &other);
	}
	if (s == errSecSuccess) {
		apps = CFArrayCreateMutable(NULL, 2, &kCFTypeArrayCallBacks);
		CFArrayAppendValue(apps, self);
		if (other != NULL) CFArrayAppendValue(apps, other);
		cfLabel = CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8);
		s = SecAccessCreate(cfLabel, apps, &access);
	}
	if (s == errSecSuccess) s = SecKeychainOpen(kcPath, &kc);
	if (s == errSecSuccess) {
		cfSvc = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
		cfAcct = CFStringCreateWithCString(NULL, acct, kCFStringEncodingUTF8);
		data = CFDataCreate(NULL, (const UInt8 *)value, (CFIndex)valueLen);
		const void *keys[] = {kSecClass, kSecAttrService, kSecAttrAccount, kSecAttrLabel, kSecValueData, kSecUseKeychain, kSecAttrAccess};
		const void *vals[] = {kSecClassGenericPassword, cfSvc, cfAcct, cfLabel, data, kc, access};
		attrs = CFDictionaryCreate(NULL, keys, vals, 7, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		s = SecItemAdd(attrs, NULL);
	}

	if (attrs) CFRelease(attrs);
	if (data) CFRelease(data);
	if (cfAcct) CFRelease(cfAcct);
	if (cfSvc) CFRelease(cfSvc);
	if (kc) CFRelease(kc);
	if (access) CFRelease(access);
	if (cfLabel) CFRelease(cfLabel);
	if (apps) CFRelease(apps);
	if (req) CFRelease(req);
	if (other) CFRelease(other);
	if (self) CFRelease(self);
	return s;
}

static OSStatus nkh_delete(const char *kcPath, const char *svc, const char *acct) {
	SecKeychainItemRef item = NULL;
	OSStatus s = nkh_find(kcPath, svc, acct, &item);
	if (s != errSecSuccess) return s;
	s = SecKeychainItemDelete(item);
	CFRelease(item);
	return s;
}

static OSStatus nkh_unlock(const char *kcPath, const void *pw, UInt32 pwLen) {
	SecKeychainRef kc = NULL;
	OSStatus s = SecKeychainOpen(kcPath, &kc);
	if (s != errSecSuccess) return s;
	s = SecKeychainUnlock(kc, pwLen, pw, true);
	CFRelease(kc);
	return s;
}

// nkh_has_item sets *found when the user's keychains hold a generic
// password for svc and acct. Only the item's attributes are looked up,
// which macOS allows without asking the user.
static OSStatus nkh_has_item(const char *svc, const char *acct, int *found) {
	*found = 0;
	SecKeychainItemRef item = NULL;
	OSStatus s = SecKeychainFindGenericPassword(NULL, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, NULL, NULL, &item);
	if (s == errSecItemNotFound) return errSecSuccess;
	if (s != errSecSuccess) return s;
	*found = 1;
	CFRelease(item);
	return errSecSuccess;
}
*/
import "C"

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/term"

	"github.com/nokey-ai/nokey/internal/filelock"
	"github.com/nokey-ai/nokey/internal/sensitive"
)

const (
	// developerIDRequirement is the designated requirement of the nokey
	// releases signed with Developer ID: what macOS records in an item's
	// list of trusted applications when the user answers "Always Allow"
	// for one of them.
	developerIDRequirement = `identifier "com.nokey-ai.nokey" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "9RGYS99MSY"`

	// developerIDPartition is the partition ID macOS files those releases
	// under.
	developerIDPartition = "teamid:9RGYS99MSY"

	// releaseCertRequirement is met by the releases signed with the
	// self-issued certificate that came before Developer ID.
	releaseCertRequirement = `identifier "com.nokey-ai.nokey" and certificate leaf = H"b0ae4543f28a964b60c1725330576c42f9db4076"`

	// stagedPrefix names the copy of an item that exists while the item is
	// re-created. The reserved prefix keeps it out of the secret list.
	stagedPrefix = reservedPrefix + "staged__"
)

// How an item's list of trusted applications relates to the requirement
// being added. The values are those nkh_trust_status sets.
const (
	trustLeave  = iota // nothing to do, see nkh_trust_status
	trustLacks         // this build is trusted and the requirement is missing
	trustHas           // the requirement is on the list
	trustAnyApp        // any application may read the item
)

// What handover has to do to an item.
const (
	todoNothing = iota
	todoRecreate
	todoPartition
)

var errItemNotFound = errors.New("keychain item not found")

func handoverError(op string, s C.OSStatus) error {
	if s == C.errSecItemNotFound {
		return fmt.Errorf("%s: %w", op, errItemNotFound)
	}
	return osStatusError(op, s)
}

// cStrings converts strs for C and returns a function that frees them.
func cStrings(strs ...string) ([]*C.char, func()) {
	out := make([]*C.char, len(strs))
	for i, s := range strs {
		out[i] = C.CString(s)
	}
	return out, func() {
		for _, p := range out {
			C.free(unsafe.Pointer(p))
		}
	}
}

// canonicalRequirement returns requirement text in the form macOS prints it.
func canonicalRequirement(text string) (string, error) {
	c, free := cStrings(text)
	defer free()
	var out [1024]C.char
	if s := C.nkh_canonical(c[0], &out[0], C.size_t(len(out))); s != C.errSecSuccess {
		return "", osStatusError("read code requirement", s)
	}
	return C.GoString(&out[0]), nil
}

// selfRequirement returns the running binary's designated requirement.
func selfRequirement() (string, error) {
	var out [1024]C.char
	if s := C.nkh_self_requirement(&out[0], C.size_t(len(out))); s != C.errSecSuccess {
		return "", osStatusError("read code signature", s)
	}
	return C.GoString(&out[0]), nil
}

// selfMeets reports whether the running binary's code signature meets the
// requirement text.
func selfMeets(requirement string) (bool, error) {
	c, free := cStrings(requirement)
	defer free()
	var meets C.int
	if s := C.nkh_self_meets(c[0], &meets); s != C.errSecSuccess {
		return false, osStatusError("check code signature", s)
	}
	return meets != 0, nil
}

func trustStatus(keychainPath, service, account, self, want string) (int, error) {
	c, free := cStrings(keychainPath, service, account, self, want)
	defer free()
	var state C.int
	if s := C.nkh_trust_status(c[0], c[1], c[2], c[3], c[4], &state); s != C.errSecSuccess {
		return trustLeave, handoverError("read access for "+account, s)
	}
	return int(state), nil
}

// readSilently returns an item's value, or an error when macOS would ask
// the user before letting the running binary read it.
func readSilently(keychainPath, service, account string) ([]byte, error) {
	c, free := cStrings(keychainPath, service, account)
	defer free()
	var data unsafe.Pointer
	var n C.UInt32
	if s := C.nkh_read(c[0], c[1], c[2], &data, &n); s != C.errSecSuccess {
		return nil, handoverError("read "+account, s)
	}
	if data == nil {
		return []byte{}, nil
	}
	defer C.SecKeychainItemFreeContent(nil, data)
	defer C.memset(data, 0, C.size_t(n))
	return C.GoBytes(data, C.int(n)), nil
}

// addItem adds an item as nokey writes them: it trusts the running binary.
// With a requirement it also trusts every program whose code signature
// meets it.
func addItem(keychainPath, service, account string, value []byte, requirement string) error {
	c, free := cStrings(keychainPath, service, account, "nokey: "+account)
	defer free()
	var cReq *C.char
	if requirement != "" {
		cReq = C.CString(requirement)
		defer C.free(unsafe.Pointer(cReq))
	}
	// Copy into C memory so the value never moves with the Go heap, and
	// zero it before freeing.
	cValue := C.CBytes(value)
	defer func() {
		C.memset(cValue, 0, C.size_t(len(value)))
		C.free(cValue)
	}()
	if s := C.nkh_add(c[0], c[1], c[2], c[3], cValue, C.UInt32(len(value)), cReq); s != C.errSecSuccess {
		return handoverError("add "+account, s)
	}
	return nil
}

func deleteItem(keychainPath, service, account string) error {
	c, free := cStrings(keychainPath, service, account)
	defer free()
	if s := C.nkh_delete(c[0], c[1], c[2]); s != C.errSecSuccess {
		return handoverError("delete "+account, s)
	}
	return nil
}

func unlockKeychain(keychainPath string, password []byte) error {
	c, free := cStrings(keychainPath)
	defer free()
	cPw := C.CBytes(password)
	defer func() {
		C.memset(cPw, 0, C.size_t(len(password)))
		C.free(cPw)
	}()
	if s := C.nkh_unlock(c[0], cPw, C.UInt32(len(password))); s != C.errSecSuccess {
		return osStatusError("unlock keychain", s)
	}
	return nil
}

func handoverLockPath(keychainPath string) string {
	return keychainPath + ".lock"
}

// lockHandover takes the lock under which items are re-created, so that
// two nokey processes never re-create the same items at once. It returns
// the function that releases the lock.
func lockHandover(keychainPath string) (func(), error) {
	f, err := os.OpenFile(handoverLockPath(keychainPath), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := filelock.Lock(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = filelock.Unlock(f)
		_ = f.Close()
	}, nil
}

// awaitHandover returns once no other nokey process is re-creating items
// in the keychain. An item is missing for a moment while it is re-created,
// and a read in that moment would report that the secret doesn't exist.
func awaitHandover(keychainPath string) {
	f, err := os.Open(handoverLockPath(keychainPath))
	if err != nil {
		// No handover has ever started for this keychain.
		return
	}
	defer f.Close()
	if filelock.Lock(f) == nil {
		_ = filelock.Unlock(f)
	}
}

// handOverToDeveloperID lets the nokey releases signed with Developer ID
// read a dedicated keychain's items without prompting. list returns the
// keychain's accounts.
//
// Each item lists the applications it trusts, by code signature. The
// releases before Developer ID are signed with a self-issued certificate,
// so no item trusts a release signed with Developer ID, and after that
// upgrade macOS would ask for the keychain password once per item. macOS
// refuses to change the list in place, even with the keychain password.
// A program that an item trusts can read the item and create it again
// with a list of its own choosing, though. So a release signed with the
// earlier certificate re-creates each item it can read without a prompt:
// the new item trusts that certificate as before and the Developer ID
// releases as well, and its partition list gains their team.
//
// Only a release signed with the earlier certificate does this. A build
// with any other signature (a local build, a fork) has no reason to give
// nokey's releases access to its items, and a Developer ID release reads
// the items that trust it already. It returns how many items changed.
func handOverToDeveloperID(keychainPath, service string, list func() ([]string, error)) (int, error) {
	if C.nkh_available() == 0 {
		return 0, nil
	}
	release, err := selfMeets(releaseCertRequirement)
	if err != nil || !release {
		return 0, err
	}
	n, err := handOver(keychainPath, service, list, developerIDRequirement, developerIDPartition, touchIDPassphrase)
	if n > 0 {
		fmt.Fprintf(os.Stderr, "nokey: allowed nokey releases signed with Developer ID to read %d keychain item(s) without prompting\n", n)
	}
	return n, err
}

// bridgeRelease is the last release signed with the earlier certificate,
// the one that runs handOverToDeveloperID.
const bridgeRelease = "0.11.4"

// Overridable in tests.
var (
	warnOut         io.Writer = os.Stderr
	warnInteractive           = func() bool {
		return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
	}
	warnWait = func() { _, _ = bufio.NewReader(os.Stdin).ReadString('\n') }
)

// warnBeforePrompts tells the user, in a Developer ID release, how many
// items macOS is about to ask about because they don't trust Developer ID
// releases yet. That happens when the user upgraded past bridgeRelease
// without running it. When Touch ID unlock is set up, bridgeRelease can
// still fix the items, and the message says how; in a terminal it waits
// for Enter so the user can stop first. It returns the number of items.
func warnBeforePrompts(keychainPath, service string, accounts []string) (int, error) {
	if C.nkh_available() == 0 {
		return 0, nil
	}
	devID, err := selfMeets(developerIDRequirement)
	if err != nil || !devID {
		return 0, err
	}
	n, err := untrustedItems(keychainPath, service, accounts, developerIDRequirement)
	if err != nil || n == 0 {
		return 0, err
	}
	bridge, err := hasLoginItem(service, TouchIDAccount)
	if err != nil {
		return n, err
	}
	writeBeforePromptsWarning(warnOut, n, bridge, runtime.GOARCH, warnInteractive())
	if warnInteractive() {
		warnWait()
	}
	return n, nil
}

// writeBeforePromptsWarning writes the message warnBeforePrompts shows.
func writeBeforePromptsWarning(w io.Writer, n int, bridge bool, arch string, interactive bool) {
	fmt.Fprintf(w, "nokey: %d keychain item(s) don't trust this release yet, so macOS will ask for the keychain password once for each. Choose Always Allow and it won't ask again.\n", n)
	if bridge {
		fmt.Fprintf(w, "nokey: To skip those prompts, stop here and run nokey %s once, then run this command again:\n", bridgeRelease)
		fmt.Fprintf(w, "  curl -fsSL https://github.com/nokey-ai/nokey/releases/download/v%[1]s/nokey_%[1]s_darwin_%[2]s.tar.gz | tar -xzf - -C \"${TMPDIR:-/tmp}\" nokey\n", bridgeRelease, arch)
		fmt.Fprintf(w, "  \"${TMPDIR:-/tmp}/nokey\" export > /dev/null\n")
	}
	if interactive {
		fmt.Fprintf(w, "Press Enter to continue, or Ctrl-C to stop.\n")
	}
}

// untrustedItems counts the items macOS would ask about before a program
// that meets requirement could read them: those whose trusted applications
// leave it out. The migration marker is left out of the count, since it
// trusts only a build from before the dedicated keychain and nokey reads it
// only in `nokey keychain` migrations.
func untrustedItems(keychainPath, service string, accounts []string, requirement string) (int, error) {
	want, err := canonicalRequirement(requirement)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, account := range accounts {
		if account == migratedToDedicatedKey || strings.HasPrefix(account, stagedPrefix) {
			continue
		}
		state, err := trustStatus(keychainPath, service, account, want, want)
		if errors.Is(err, errItemNotFound) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if state != trustHas && state != trustAnyApp {
			n++
		}
	}
	return n, nil
}

// hasLoginItem reports whether the user's keychains hold a generic
// password for service and account, without reading it.
func hasLoginItem(service, account string) (bool, error) {
	c, free := cStrings(service, account)
	defer free()
	var found C.int
	if s := C.nkh_has_item(c[0], c[1], &found); s != C.errSecSuccess {
		return false, osStatusError("look up "+account, s)
	}
	return found != 0, nil
}

// handover is one pass over a keychain that adds a requirement to the
// applications its items trust and a partition to their partition lists.
type handover struct {
	keychainPath string
	service      string
	// self and want are the running binary's designated requirement and
	// the requirement to add, in canonical text.
	self, want string
	// requirement is the requirement to add, as written.
	requirement string
	partition   string
}

// handOver makes the given keychain's items trust every program that meets
// requirement, and adds partition to their partition lists. It fetches the
// keychain password only when there is something to change.
func handOver(keychainPath, service string, list func() ([]string, error), requirement, partition string, passphrase func(service string) ([]byte, error)) (int, error) {
	self, err := selfRequirement()
	if err != nil {
		return 0, err
	}
	want, err := canonicalRequirement(requirement)
	if err != nil {
		return 0, err
	}
	h := &handover{keychainPath: keychainPath, service: service, self: self, want: want, requirement: requirement, partition: partition}

	accounts, err := list()
	if err != nil {
		return 0, err
	}
	pending, err := h.pending(accounts)
	if err != nil || !pending {
		return 0, err
	}

	pw, err := passphrase(service)
	if err != nil {
		// Without Touch ID set up there is no stored passphrase, and the
		// items stay as they are.
		return 0, nil
	}
	defer sensitive.ClearBytes(pw)

	unlock, err := lockHandover(keychainPath)
	if err != nil {
		return 0, fmt.Errorf("lock keychain items: %w", err)
	}
	defer unlock()
	// Another nokey process may have done the work while this one waited
	// for the lock.
	if accounts, err = list(); err != nil {
		return 0, err
	}
	// Adding and deleting items in a locked keychain would make macOS ask
	// the user to unlock it.
	if err := unlockKeychain(keychainPath, pw); err != nil {
		return 0, err
	}
	return h.run(accounts, pw)
}

// todo reports what an item needs. An item that no longer exists needs
// nothing.
func (h *handover) todo(account string) (int, error) {
	state, err := trustStatus(h.keychainPath, h.service, account, h.self, h.want)
	if errors.Is(err, errItemNotFound) {
		return todoNothing, nil
	}
	if err != nil {
		return todoNothing, err
	}
	switch state {
	case trustLacks:
		return todoRecreate, nil
	case trustHas:
		// Writing an item resets its partition list to the writer's own
		// entry and keeps the trusted applications.
		missing, err := partitionMissing(h.keychainPath, h.service, account, h.partition)
		if err != nil {
			return todoNothing, err
		}
		if missing {
			return todoPartition, nil
		}
	}
	return todoNothing, nil
}

func (h *handover) pending(accounts []string) (bool, error) {
	for _, account := range accounts {
		if strings.HasPrefix(account, stagedPrefix) {
			return true, nil
		}
		todo, err := h.todo(account)
		if err != nil {
			return false, err
		}
		if todo != todoNothing {
			return true, nil
		}
	}
	return false, nil
}

// run changes every item that needs it and returns how many it changed.
func (h *handover) run(accounts []string, pw []byte) (int, error) {
	n := 0
	// Finish what an interrupted pass left behind.
	for _, staged := range accounts {
		account, ok := strings.CutPrefix(staged, stagedPrefix)
		if !ok {
			continue
		}
		if slices.Contains(accounts, account) {
			// The pass stopped before it deleted the item, or after it
			// created the new one.
			if err := h.dropCopy(account, pw); err != nil {
				return n, err
			}
			continue
		}
		if err := h.restore(account, pw); err != nil {
			return n, err
		}
		n++
	}
	for _, account := range accounts {
		if strings.HasPrefix(account, stagedPrefix) {
			continue
		}
		todo, err := h.todo(account)
		if err != nil {
			return n, err
		}
		switch todo {
		case todoRecreate:
			done, err := h.recreate(account, pw)
			if err != nil {
				return n, err
			}
			if done {
				n++
			}
		case todoPartition:
			if err := addPartition(h.keychainPath, h.service, account, h.partition, pw); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// recreate replaces an item with one that also trusts the requirement. It
// reports false, and leaves the item alone, when macOS would ask the user
// before letting this build read it.
//
// The value is kept in a second item until the new item exists, and that
// copy carries the partition list, so a pass that stops halfway loses
// nothing: the next pass restores the item from the copy.
func (h *handover) recreate(account string, pw []byte) (bool, error) {
	value, err := readSilently(h.keychainPath, h.service, account)
	if err != nil {
		return false, nil
	}
	defer sensitive.ClearBytes(value)
	staged := stagedPrefix + account
	if err := addItem(h.keychainPath, h.service, staged, value, ""); err != nil {
		return false, fmt.Errorf("copy %s: %w", account, err)
	}
	// The builds on the old partition list keep their access, so a nokey
	// that is already running doesn't start to prompt. This is also where
	// a wrong keychain password shows, while the item is still untouched.
	if err := h.copyPartitions(account, staged, pw); err != nil {
		_ = deleteItem(h.keychainPath, h.service, staged)
		return false, err
	}
	if err := deleteItem(h.keychainPath, h.service, account); err != nil {
		_ = deleteItem(h.keychainPath, h.service, staged)
		return false, err
	}
	if err := h.restore(account, pw); err != nil {
		return false, err
	}
	return true, nil
}

// restore creates an item from its copy and deletes the copy.
func (h *handover) restore(account string, pw []byte) error {
	staged := stagedPrefix + account
	fail := func(err error) error {
		return fmt.Errorf("re-create %s (its value is kept in the keychain item %s): %w", account, staged, err)
	}
	value, err := readSilently(h.keychainPath, h.service, staged)
	if err != nil {
		return fail(err)
	}
	defer sensitive.ClearBytes(value)
	if err := addItem(h.keychainPath, h.service, account, value, h.requirement); err != nil {
		return fail(err)
	}
	if err := h.dropCopy(account, pw); err != nil {
		return fail(err)
	}
	return nil
}

// dropCopy gives an item its copy's partition list and deletes the copy.
func (h *handover) dropCopy(account string, pw []byte) error {
	staged := stagedPrefix + account
	if err := h.copyPartitions(staged, account, pw); err != nil {
		return err
	}
	return deleteItem(h.keychainPath, h.service, staged)
}

// copyPartitions adds one item's partitions, and the partition being
// handed over to, to another item's partition list.
func (h *handover) copyPartitions(from, to string, pw []byte) error {
	partitions, err := partitionsOf(h.keychainPath, h.service, from)
	if err != nil {
		return err
	}
	partitions = append(partitions, h.partition)
	return addPartition(h.keychainPath, h.service, to, strings.Join(partitions, ","), pw)
}
