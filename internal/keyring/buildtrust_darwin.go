//go:build darwin

package keyring

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>
#include <string.h>

// Declared in Apple's private SecKeychainItemPriv.h and exported by
// Security.framework; /usr/bin/security uses it for
// set-generic-password-partition-list. The public SecKeychainItemSetAccess
// asks the user to confirm each change instead of taking the password.
extern OSStatus SecKeychainItemSetAccessWithPassword(SecKeychainItemRef itemRef, SecAccessRef accessRef, UInt32 passwordLength, const void *password);

// nk_self_identity writes the running binary's cdhash as 40 hex characters
// into out and its team identifier into team (empty when the signature has
// none), and sets *has_cert when it is signed with a certificate rather
// than ad-hoc.
static OSStatus nk_self_identity(char out[41], char *team, size_t team_len, int *has_cert) {
	SecCodeRef code = NULL;
	SecStaticCodeRef staticCode = NULL;
	CFDictionaryRef info = NULL;
	OSStatus s = SecCodeCopySelf(kSecCSDefaultFlags, &code);
	if (s != errSecSuccess) return s;
	s = SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &staticCode);
	CFRelease(code);
	if (s != errSecSuccess) return s;
	s = SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &info);
	CFRelease(staticCode);
	if (s != errSecSuccess) return s;

	CFDataRef unique = CFDictionaryGetValue(info, kSecCodeInfoUnique);
	CFArrayRef certs = CFDictionaryGetValue(info, kSecCodeInfoCertificates);
	*has_cert = certs != NULL && CFArrayGetCount(certs) > 0;
	team[0] = '\0';
	CFStringRef teamID = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
	if (teamID != NULL && CFGetTypeID(teamID) == CFStringGetTypeID() &&
		!CFStringGetCString(teamID, team, (CFIndex)team_len, kCFStringEncodingUTF8)) {
		team[0] = '\0';
	}
	if (unique == NULL || CFDataGetLength(unique) < 20) {
		CFRelease(info);
		return errSecCSUnsigned;
	}
	const UInt8 *p = CFDataGetBytePtr(unique);
	for (int i = 0; i < 20; i++) snprintf(out + 2 * i, 3, "%02x", p[i]);
	CFRelease(info);
	return errSecSuccess;
}

// nk_partitions decodes a partition-list ACL description: a hex-encoded
// property list of the form {Partitions: [string, ...]}. Returns NULL if
// the description isn't one.
static CFArrayRef nk_partitions(CFStringRef desc) {
	char buf[8192];
	if (!CFStringGetCString(desc, buf, sizeof buf, kCFStringEncodingUTF8)) return NULL;
	size_t n = strlen(buf);
	if (n == 0 || n % 2 != 0) return NULL;
	UInt8 *bytes = malloc(n / 2);
	if (bytes == NULL) return NULL;
	for (size_t i = 0; i < n / 2; i++) {
		unsigned int b;
		if (sscanf(buf + 2 * i, "%2x", &b) != 1) { free(bytes); return NULL; }
		bytes[i] = (UInt8)b;
	}
	CFDataRef data = CFDataCreate(NULL, bytes, (CFIndex)(n / 2));
	free(bytes);
	CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	if (plist == NULL) return NULL;
	CFArrayRef result = NULL;
	if (CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
		CFTypeRef v = CFDictionaryGetValue(plist, CFSTR("Partitions"));
		if (v != NULL && CFGetTypeID(v) == CFArrayGetTypeID()) result = CFRetain(v);
	}
	CFRelease(plist);
	return result;
}

// nk_encode_partitions is the inverse of nk_partitions.
static CFStringRef nk_encode_partitions(CFArrayRef partitions) {
	const void *keys[] = {CFSTR("Partitions")};
	const void *vals[] = {partitions};
	CFDictionaryRef dict = CFDictionaryCreate(NULL, keys, vals, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDataRef data = CFPropertyListCreateData(NULL, dict, kCFPropertyListXMLFormat_v1_0, 0, NULL);
	CFRelease(dict);
	if (data == NULL) return NULL;
	CFIndex len = CFDataGetLength(data);
	const UInt8 *p = CFDataGetBytePtr(data);
	char *hex = malloc((size_t)len * 2 + 1);
	if (hex == NULL) { CFRelease(data); return NULL; }
	for (CFIndex i = 0; i < len; i++) snprintf(hex + 2 * i, 3, "%02x", p[i]);
	CFRelease(data);
	CFStringRef s = CFStringCreateWithCString(NULL, hex, kCFStringEncodingUTF8);
	free(hex);
	return s;
}

static OSStatus nk_find_item(const char *kcPath, const char *svc, const char *acct, SecKeychainRef *kc, SecKeychainItemRef *item) {
	OSStatus s = SecKeychainOpen(kcPath, kc);
	if (s != errSecSuccess) return s;
	// No data is requested, so finding the item never prompts.
	s = SecKeychainFindGenericPassword(*kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, NULL, NULL, item);
	if (s != errSecSuccess) CFRelease(*kc);
	return s;
}

// nk_partition_status sets *missing when the item restricts access to a
// partition list that doesn't contain pid. Items without a partition list
// aren't restricted, so they are never missing it.
static OSStatus nk_partition_status(const char *kcPath, const char *svc, const char *acct, const char *pid, int *missing) {
	SecKeychainRef kc;
	SecKeychainItemRef item;
	*missing = 0;
	OSStatus s = nk_find_item(kcPath, svc, acct, &kc, &item);
	if (s != errSecSuccess) return s;
	SecAccessRef access = NULL;
	s = SecKeychainItemCopyAccess(item, &access);
	CFRelease(item);
	CFRelease(kc);
	if (s != errSecSuccess) return s;

	CFStringRef want = CFStringCreateWithCString(NULL, pid, kCFStringEncodingUTF8);
	CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationPartitionID);
	if (acls != NULL) {
		for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
			CFArrayRef apps = NULL;
			CFStringRef desc = NULL;
			SecKeychainPromptSelector sel;
			if (SecACLCopyContents((SecACLRef)CFArrayGetValueAtIndex(acls, i), &apps, &desc, &sel) != errSecSuccess) continue;
			CFArrayRef parts = desc ? nk_partitions(desc) : NULL;
			if (parts != NULL) {
				if (!CFArrayContainsValue(parts, CFRangeMake(0, CFArrayGetCount(parts)), want)) *missing = 1;
				CFRelease(parts);
			}
			if (apps) CFRelease(apps);
			if (desc) CFRelease(desc);
		}
		CFRelease(acls);
	}
	CFRelease(want);
	CFRelease(access);
	return errSecSuccess;
}

// nk_partition_list writes the item's partition IDs into out, separated by
// commas. An item without a partition list gives an empty string.
static OSStatus nk_partition_list(const char *kcPath, const char *svc, const char *acct, char *out, size_t outLen) {
	SecKeychainRef kc;
	SecKeychainItemRef item;
	out[0] = '\0';
	OSStatus s = nk_find_item(kcPath, svc, acct, &kc, &item);
	if (s != errSecSuccess) return s;
	SecAccessRef access = NULL;
	s = SecKeychainItemCopyAccess(item, &access);
	CFRelease(item);
	CFRelease(kc);
	if (s != errSecSuccess) return s;

	CFMutableStringRef joined = CFStringCreateMutable(NULL, 0);
	CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationPartitionID);
	if (acls != NULL) {
		for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
			CFArrayRef apps = NULL;
			CFStringRef desc = NULL;
			SecKeychainPromptSelector sel;
			if (SecACLCopyContents((SecACLRef)CFArrayGetValueAtIndex(acls, i), &apps, &desc, &sel) != errSecSuccess) continue;
			CFArrayRef parts = desc ? nk_partitions(desc) : NULL;
			for (CFIndex j = 0; parts != NULL && j < CFArrayGetCount(parts); j++) {
				CFTypeRef part = CFArrayGetValueAtIndex(parts, j);
				if (CFGetTypeID(part) != CFStringGetTypeID()) continue;
				if (CFStringGetLength(joined) > 0) CFStringAppend(joined, CFSTR(","));
				CFStringAppend(joined, part);
			}
			if (parts) CFRelease(parts);
			if (apps) CFRelease(apps);
			if (desc) CFRelease(desc);
		}
		CFRelease(acls);
	}
	if (!CFStringGetCString(joined, out, (CFIndex)outLen, kCFStringEncodingUTF8)) {
		out[0] = '\0';
		s = errSecBufferTooSmall;
	}
	CFRelease(joined);
	CFRelease(access);
	return s;
}

// nk_add_partition appends to the item's partition list each of the
// comma-separated IDs in pids that it lacks. Changing an item's access
// needs the keychain password.
static OSStatus nk_add_partition(const char *kcPath, const char *svc, const char *acct, const char *pids, const void *pw, UInt32 pwLen) {
	SecKeychainRef kc;
	SecKeychainItemRef item;
	OSStatus s = nk_find_item(kcPath, svc, acct, &kc, &item);
	if (s != errSecSuccess) return s;
	SecAccessRef access = NULL;
	s = SecKeychainItemCopyAccess(item, &access);
	if (s != errSecSuccess) { CFRelease(item); CFRelease(kc); return s; }

	CFStringRef all = CFStringCreateWithCString(NULL, pids, kCFStringEncodingUTF8);
	CFArrayRef want = CFStringCreateArrayBySeparatingStrings(NULL, all, CFSTR(","));
	CFRelease(all);
	int changed = 0;
	CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationPartitionID);
	if (acls != NULL) {
		for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
			SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, i);
			CFArrayRef apps = NULL;
			CFStringRef desc = NULL;
			SecKeychainPromptSelector sel;
			if (SecACLCopyContents(acl, &apps, &desc, &sel) != errSecSuccess) continue;
			CFArrayRef parts = desc ? nk_partitions(desc) : NULL;
			if (parts != NULL) {
				CFMutableArrayRef next = CFArrayCreateMutableCopy(NULL, 0, parts);
				int added = 0;
				for (CFIndex j = 0; j < CFArrayGetCount(want); j++) {
					CFStringRef pid = CFArrayGetValueAtIndex(want, j);
					if (CFStringGetLength(pid) == 0 || CFArrayContainsValue(next, CFRangeMake(0, CFArrayGetCount(next)), pid)) continue;
					CFArrayAppendValue(next, pid);
					added = 1;
				}
				CFStringRef encoded = added ? nk_encode_partitions(next) : NULL;
				CFRelease(next);
				if (added && encoded == NULL) {
					s = errSecAllocate;
				} else if (added) {
					s = SecACLSetContents(acl, apps, encoded, sel);
					CFRelease(encoded);
					if (s == errSecSuccess) changed = 1;
				}
			}
			if (parts) CFRelease(parts);
			if (apps) CFRelease(apps);
			if (desc) CFRelease(desc);
			if (s != errSecSuccess) break;
		}
		CFRelease(acls);
	}
	CFRelease(want);
	if (s == errSecSuccess && changed) s = SecKeychainItemSetAccessWithPassword(item, access, pwLen, pw);
	CFRelease(access);
	CFRelease(item);
	CFRelease(kc);
	return s;
}

// nk_login_password reads a generic password from the default keychain
// search list (the login keychain). The caller frees *data with
// SecKeychainItemFreeContent.
static OSStatus nk_login_password(const char *svc, const char *acct, void **data, UInt32 *len) {
	return SecKeychainFindGenericPassword(NULL, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, len, data, NULL);
}

// nk_read_noninteractive reads an item's data with user interaction turned
// off, so access that would prompt fails with errSecInteractionNotAllowed.
static OSStatus nk_read_noninteractive(const char *kcPath, const char *svc, const char *acct) {
	SecKeychainRef kc;
	OSStatus s = SecKeychainOpen(kcPath, &kc);
	if (s != errSecSuccess) return s;
	Boolean prev = true;
	SecKeychainGetUserInteractionAllowed(&prev);
	SecKeychainSetUserInteractionAllowed(false);
	void *data = NULL;
	UInt32 len = 0;
	s = SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, &len, &data, NULL);
	SecKeychainSetUserInteractionAllowed(prev);
	if (data != NULL) {
		memset(data, 0, len);
		SecKeychainItemFreeContent(NULL, data);
	}
	CFRelease(kc);
	return s;
}
*/
import "C"

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"github.com/nokey-ai/nokey/internal/sensitive"
)

// osStatusError describes a Security framework result code.
func osStatusError(op string, s C.OSStatus) error {
	msg := C.SecCopyErrorMessageString(s, nil)
	if msg == 0 {
		return fmt.Errorf("%s: OSStatus %d", op, int(s))
	}
	defer C.CFRelease(C.CFTypeRef(msg))
	var buf [256]C.char
	C.CFStringGetCString(msg, &buf[0], C.CFIndex(len(buf)), C.kCFStringEncodingUTF8)
	return fmt.Errorf("%s: %s (%d)", op, C.GoString(&buf[0]), int(s))
}

// buildSignature is what the keychain needs to know about a binary.
type buildSignature struct {
	// partition is the ID macOS looks for in an item's partition list.
	partition string
	// cert is set when the binary is signed with a certificate rather than
	// ad-hoc.
	cert bool
}

// partitionID returns the ID macOS files a binary under, as securityd
// derives it for code Apple didn't sign: the team identifier when the
// signature has one, which only an Apple-issued certificate gives it, and
// the code hash otherwise.
func partitionID(team, cdhash string) string {
	if team != "" {
		return "teamid:" + team
	}
	return "cdhash:" + cdhash
}

// runningBuild reads the running binary's code signature.
func runningBuild() (buildSignature, error) {
	var out [41]C.char
	var team [64]C.char
	var hasCert C.int
	if s := C.nk_self_identity(&out[0], &team[0], C.size_t(len(team)), &hasCert); s != C.errSecSuccess {
		return buildSignature{}, osStatusError("read code signature", s)
	}
	return buildSignature{
		partition: partitionID(C.GoString(&team[0]), C.GoString(&out[0])),
		cert:      hasCert != 0,
	}, nil
}

func partitionMissing(keychainPath, service, account, partition string) (bool, error) {
	cPath, cSvc, cAcct, cPid := C.CString(keychainPath), C.CString(service), C.CString(account), C.CString(partition)
	defer C.free(unsafe.Pointer(cPath))
	defer C.free(unsafe.Pointer(cSvc))
	defer C.free(unsafe.Pointer(cAcct))
	defer C.free(unsafe.Pointer(cPid))
	var missing C.int
	if s := C.nk_partition_status(cPath, cSvc, cAcct, cPid, &missing); s != C.errSecSuccess {
		return false, osStatusError("read access for "+account, s)
	}
	return missing != 0, nil
}

// partitionsOf returns the item's partition list.
func partitionsOf(keychainPath, service, account string) ([]string, error) {
	cPath, cSvc, cAcct := C.CString(keychainPath), C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cPath))
	defer C.free(unsafe.Pointer(cSvc))
	defer C.free(unsafe.Pointer(cAcct))
	var out [8192]C.char
	if s := C.nk_partition_list(cPath, cSvc, cAcct, &out[0], C.size_t(len(out))); s != C.errSecSuccess {
		return nil, osStatusError("read access for "+account, s)
	}
	if out[0] == 0 {
		return nil, nil
	}
	return strings.Split(C.GoString(&out[0]), ","), nil
}

// addPartition adds the partitions (one ID, or several separated by commas)
// that the item's partition list lacks.
func addPartition(keychainPath, service, account, partitions string, password []byte) error {
	cPath, cSvc, cAcct, cPid := C.CString(keychainPath), C.CString(service), C.CString(account), C.CString(partitions)
	defer C.free(unsafe.Pointer(cPath))
	defer C.free(unsafe.Pointer(cSvc))
	defer C.free(unsafe.Pointer(cAcct))
	defer C.free(unsafe.Pointer(cPid))
	// Copy into C memory so the password never moves with the Go heap, and
	// zero it before freeing.
	cPw := C.CBytes(password)
	defer func() {
		C.memset(cPw, 0, C.size_t(len(password)))
		C.free(cPw)
	}()
	if s := C.nk_add_partition(cPath, cSvc, cAcct, cPid, cPw, C.UInt32(len(password))); s != C.errSecSuccess {
		return osStatusError("update access for "+account, s)
	}
	return nil
}

// touchIDPassphrase reads the dedicated keychain's passphrase that
// byteness/keyring stores in the login keychain for Touch ID unlock.
func touchIDPassphrase(service string) ([]byte, error) {
	cSvc, cAcct := C.CString(service), C.CString(TouchIDAccount)
	defer C.free(unsafe.Pointer(cSvc))
	defer C.free(unsafe.Pointer(cAcct))
	var data unsafe.Pointer
	var n C.UInt32
	if s := C.nk_login_password(cSvc, cAcct, &data, &n); s != C.errSecSuccess {
		return nil, osStatusError("read Touch ID passphrase", s)
	}
	defer C.SecKeychainItemFreeContent(nil, data)
	defer C.memset(data, 0, C.size_t(n))
	return C.GoBytes(data, C.int(n)), nil
}

// trustRunningBuild lets the running nokey build read the given items in a
// dedicated keychain without prompting.
//
// Each item records the builds that may read it (its partition list), and
// macOS asks for the keychain password, once per item, when the reader
// isn't among them. A build signed with a Developer ID is recorded by its
// team, so one entry covers every later release. A build signed with any
// other certificate is recorded by its code hash, which is new with every
// upgrade. This adds the running build's entry to each item that lacks it,
// using the passphrase stored for Touch ID unlock.
//
// Only the partition list changes. Each item also lists the applications
// it trusts, by signature, and macOS refuses to change that list with the
// passphrase. A build whose signature an item doesn't trust therefore gains
// nothing from being added here, and the first build under a new
// certificate still has to be allowed by the user, once per item. Ad-hoc
// builds are skipped. It returns how many items were updated.
func trustRunningBuild(keychainPath, service string, accounts []string) (int, error) {
	build, err := runningBuild()
	if err != nil || !build.cert {
		return 0, err
	}
	return trustBuild(keychainPath, service, accounts, build.partition, touchIDPassphrase)
}

// trustBuild adds partition to each item that lacks it, fetching the
// keychain password only when there is something to change.
func trustBuild(keychainPath, service string, accounts []string, partition string, passphrase func(service string) ([]byte, error)) (int, error) {
	var missing []string
	for _, acct := range accounts {
		m, err := partitionMissing(keychainPath, service, acct, partition)
		if err != nil {
			return 0, err
		}
		if m {
			missing = append(missing, acct)
		}
	}
	if len(missing) == 0 {
		return 0, nil
	}

	pw, err := passphrase(service)
	if err != nil {
		// Without Touch ID set up there is no stored passphrase, and macOS
		// prompts per item as before.
		return 0, nil
	}
	defer sensitive.ClearBytes(pw)
	for i, acct := range missing {
		if err := addPartition(keychainPath, service, acct, partition, pw); err != nil {
			return i, err
		}
	}
	fmt.Fprintf(os.Stderr, "nokey: added this build to the access list of %d keychain item(s)\n", len(missing))
	return len(missing), nil
}

// readWithoutPrompt reports whether the running binary can read the item's
// data without macOS asking the user. Tests use it to observe partition
// lists taking effect.
func readWithoutPrompt(keychainPath, service, account string) error {
	cPath, cSvc, cAcct := C.CString(keychainPath), C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(cPath))
	defer C.free(unsafe.Pointer(cSvc))
	defer C.free(unsafe.Pointer(cAcct))
	if s := C.nk_read_noninteractive(cPath, cSvc, cAcct); s != C.errSecSuccess {
		return osStatusError("read "+account, s)
	}
	return nil
}
