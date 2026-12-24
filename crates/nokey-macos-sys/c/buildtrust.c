#define __STDC_WANT_LIB_EXT1__ 1
#include "nokey_macos.h"

#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Declared in Apple's private SecKeychainItemPriv.h and exported by
 * Security.framework; /usr/bin/security uses it for
 * set-generic-password-partition-list. The public SecKeychainItemSetAccess
 * asks the user to confirm each change instead of taking the password. */
extern OSStatus SecKeychainItemSetAccessWithPassword(
    SecKeychainItemRef itemRef,
    SecAccessRef accessRef,
    UInt32 passwordLength,
    const void *password
);

OSStatus nk_self_cdhash(char out[41], int *has_cert) {
    if (out == NULL || has_cert == NULL) {
        return errSecParam;
    }
    out[0] = '\0';
    *has_cert = 0;

    SecCodeRef code = NULL;
    SecStaticCodeRef staticCode = NULL;
    CFDictionaryRef info = NULL;
    OSStatus s = SecCodeCopySelf(kSecCSDefaultFlags, &code);
    if (s != errSecSuccess) {
        return s;
    }
    s = SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &staticCode);
    CFRelease(code);
    if (s != errSecSuccess) {
        return s;
    }
    s = SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &info);
    CFRelease(staticCode);
    if (s != errSecSuccess) {
        return s;
    }

    CFDataRef unique = (CFDataRef)CFDictionaryGetValue(info, kSecCodeInfoUnique);
    CFArrayRef certs = (CFArrayRef)CFDictionaryGetValue(info, kSecCodeInfoCertificates);
    *has_cert = (certs != NULL && CFArrayGetCount(certs) > 0) ? 1 : 0;
    if (unique == NULL || CFGetTypeID(unique) != CFDataGetTypeID() || CFDataGetLength(unique) < 20) {
        CFRelease(info);
        return errSecCSUnsigned;
    }
    const UInt8 *p = CFDataGetBytePtr(unique);
    for (int i = 0; i < 20; i++) {
        snprintf(out + 2 * i, 3, "%02x", p[i]);
    }
    out[40] = '\0';
    CFRelease(info);
    return errSecSuccess;
}

/* Decodes a partition-list ACL description: a hex-encoded property list of
 * the form {Partitions: [string, ...]}. Returns NULL if not one. */
static CFArrayRef nk_partitions(CFStringRef desc) {
    if (desc == NULL) {
        return NULL;
    }
    CFIndex strLen = CFStringGetLength(desc);
    CFIndex maxSize = CFStringGetMaximumSizeForEncoding(strLen, kCFStringEncodingUTF8) + 1;
    if (maxSize <= 1) {
        return NULL;
    }
    char *buf = (char *)malloc((size_t)maxSize);
    if (buf == NULL) {
        return NULL;
    }
    if (!CFStringGetCString(desc, buf, maxSize, kCFStringEncodingUTF8)) {
        free(buf);
        return NULL;
    }
    size_t n = strlen(buf);
    if (n == 0 || n % 2 != 0) {
        free(buf);
        return NULL;
    }
    UInt8 *bytes = (UInt8 *)malloc(n / 2);
    if (bytes == NULL) {
        free(buf);
        return NULL;
    }
    for (size_t i = 0; i < n / 2; i++) {
        unsigned int b = 0;
        if (sscanf(buf + 2 * i, "%2x", &b) != 1) {
            free(bytes);
            free(buf);
            return NULL;
        }
        bytes[i] = (UInt8)b;
    }
    free(buf);

    CFDataRef data = CFDataCreate(NULL, bytes, (CFIndex)(n / 2));
    free(bytes);
    if (data == NULL) {
        return NULL;
    }
    CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
    CFRelease(data);
    if (plist == NULL) {
        return NULL;
    }
    CFArrayRef result = NULL;
    if (CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
        CFTypeRef v = CFDictionaryGetValue((CFDictionaryRef)plist, CFSTR("Partitions"));
        if (v != NULL && CFGetTypeID(v) == CFArrayGetTypeID()) {
            result = (CFArrayRef)CFRetain(v);
        }
    }
    CFRelease(plist);
    return result;
}

/* Inverse of nk_partitions. */
static CFStringRef nk_encode_partitions(CFArrayRef partitions) {
    const void *keys[] = {CFSTR("Partitions")};
    const void *vals[] = {partitions};
    CFDictionaryRef dict = CFDictionaryCreate(
        NULL,
        keys,
        vals,
        1,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    if (dict == NULL) {
        return NULL;
    }
    CFDataRef data = CFPropertyListCreateData(NULL, dict, kCFPropertyListXMLFormat_v1_0, 0, NULL);
    CFRelease(dict);
    if (data == NULL) {
        return NULL;
    }
    CFIndex len = CFDataGetLength(data);
    const UInt8 *p = CFDataGetBytePtr(data);
    char *hex = (char *)malloc((size_t)len * 2 + 1);
    if (hex == NULL) {
        CFRelease(data);
        return NULL;
    }
    for (CFIndex i = 0; i < len; i++) {
        snprintf(hex + 2 * i, 3, "%02x", p[i]);
    }
    hex[len * 2] = '\0';
    CFRelease(data);
    CFStringRef s = CFStringCreateWithCString(NULL, hex, kCFStringEncodingUTF8);
    free(hex);
    return s;
}

static OSStatus nk_find_item(
    const char *kc_path,
    const char *svc,
    const char *acct,
    SecKeychainRef *kc,
    SecKeychainItemRef *item
) {
    if (kc_path == NULL || svc == NULL || acct == NULL || kc == NULL || item == NULL) {
        return errSecParam;
    }
    *kc = NULL;
    *item = NULL;
    OSStatus s = SecKeychainOpen(kc_path, kc);
    if (s != errSecSuccess) {
        return s;
    }
    /* No data is requested, so finding the item never prompts. */
    s = SecKeychainFindGenericPassword(
        *kc,
        (UInt32)strlen(svc),
        svc,
        (UInt32)strlen(acct),
        acct,
        NULL,
        NULL,
        item
    );
    if (s != errSecSuccess) {
        CFRelease(*kc);
        *kc = NULL;
    }
    return s;
}

OSStatus nk_partition_status(
    const char *kc_path,
    const char *svc,
    const char *acct,
    const char *pid,
    int *missing
) {
    if (pid == NULL || missing == NULL) {
        return errSecParam;
    }
    *missing = 0;

    SecKeychainRef kc = NULL;
    SecKeychainItemRef item = NULL;
    OSStatus s = nk_find_item(kc_path, svc, acct, &kc, &item);
    if (s != errSecSuccess) {
        return s;
    }
    SecAccessRef access = NULL;
    s = SecKeychainItemCopyAccess(item, &access);
    CFRelease(item);
    CFRelease(kc);
    if (s != errSecSuccess) {
        return s;
    }

    CFStringRef want = CFStringCreateWithCString(NULL, pid, kCFStringEncodingUTF8);
    if (want == NULL) {
        CFRelease(access);
        return errSecAllocate;
    }
    CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationPartitionID);
    if (acls != NULL) {
        for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
            CFArrayRef apps = NULL;
            CFStringRef desc = NULL;
            SecKeychainPromptSelector sel = 0;
            if (SecACLCopyContents((SecACLRef)CFArrayGetValueAtIndex(acls, i), &apps, &desc, &sel) != errSecSuccess) {
                continue;
            }
            CFArrayRef parts = desc ? nk_partitions(desc) : NULL;
            if (parts != NULL) {
                if (!CFArrayContainsValue(parts, CFRangeMake(0, CFArrayGetCount(parts)), want)) {
                    *missing = 1;
                }
                CFRelease(parts);
            }
            if (apps) {
                CFRelease(apps);
            }
            if (desc) {
                CFRelease(desc);
            }
        }
        CFRelease(acls);
    }
    CFRelease(want);
    CFRelease(access);
    return errSecSuccess;
}

OSStatus nk_partition_list(
    const char *kc_path,
    const char *svc,
    const char *acct,
    char *out,
    size_t out_len
) {
    if (out == NULL || out_len == 0) {
        return errSecParam;
    }
    out[0] = '\0';

    SecKeychainRef kc = NULL;
    SecKeychainItemRef item = NULL;
    OSStatus s = nk_find_item(kc_path, svc, acct, &kc, &item);
    if (s != errSecSuccess) {
        return s;
    }
    SecAccessRef access = NULL;
    s = SecKeychainItemCopyAccess(item, &access);
    CFRelease(item);
    CFRelease(kc);
    if (s != errSecSuccess) {
        return s;
    }

    CFMutableStringRef joined = CFStringCreateMutable(NULL, 0);
    if (joined == NULL) {
        CFRelease(access);
        return errSecAllocate;
    }
    CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationPartitionID);
    if (acls != NULL) {
        for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
            CFArrayRef apps = NULL;
            CFStringRef desc = NULL;
            SecKeychainPromptSelector sel = 0;
            if (SecACLCopyContents((SecACLRef)CFArrayGetValueAtIndex(acls, i), &apps, &desc, &sel) != errSecSuccess) {
                continue;
            }
            CFArrayRef parts = desc ? nk_partitions(desc) : NULL;
            for (CFIndex j = 0; parts != NULL && j < CFArrayGetCount(parts); j++) {
                CFTypeRef part = CFArrayGetValueAtIndex(parts, j);
                if (CFGetTypeID(part) != CFStringGetTypeID()) {
                    continue;
                }
                if (CFStringGetLength(joined) > 0) {
                    CFStringAppend(joined, CFSTR(","));
                }
                CFStringAppend(joined, (CFStringRef)part);
            }
            if (parts) {
                CFRelease(parts);
            }
            if (apps) {
                CFRelease(apps);
            }
            if (desc) {
                CFRelease(desc);
            }
        }
        CFRelease(acls);
    }
    if (!CFStringGetCString(joined, out, (CFIndex)out_len, kCFStringEncodingUTF8)) {
        out[0] = '\0';
        s = errSecBufferTooSmall;
    }
    CFRelease(joined);
    CFRelease(access);
    return s;
}

OSStatus nk_add_partition(
    const char *kc_path,
    const char *svc,
    const char *acct,
    const char *pids,
    const void *pw,
    UInt32 pw_len
) {
    if (pids == NULL || (pw == NULL && pw_len > 0)) {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    SecKeychainItemRef item = NULL;
    OSStatus s = nk_find_item(kc_path, svc, acct, &kc, &item);
    if (s != errSecSuccess) {
        return s;
    }
    SecAccessRef access = NULL;
    s = SecKeychainItemCopyAccess(item, &access);
    if (s != errSecSuccess) {
        CFRelease(item);
        CFRelease(kc);
        return s;
    }

    CFStringRef all = CFStringCreateWithCString(NULL, pids, kCFStringEncodingUTF8);
    if (all == NULL) {
        CFRelease(access);
        CFRelease(item);
        CFRelease(kc);
        return errSecAllocate;
    }
    CFArrayRef want = CFStringCreateArrayBySeparatingStrings(NULL, all, CFSTR(","));
    CFRelease(all);
    if (want == NULL) {
        CFRelease(access);
        CFRelease(item);
        CFRelease(kc);
        return errSecAllocate;
    }

    int changed = 0;
    CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationPartitionID);
    if (acls != NULL) {
        for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
            SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, i);
            CFArrayRef apps = NULL;
            CFStringRef desc = NULL;
            SecKeychainPromptSelector sel = 0;
            if (SecACLCopyContents(acl, &apps, &desc, &sel) != errSecSuccess) {
                continue;
            }
            CFArrayRef parts = desc ? nk_partitions(desc) : NULL;
            if (parts != NULL) {
                CFMutableArrayRef next = CFArrayCreateMutableCopy(NULL, 0, parts);
                if (next == NULL) {
                    s = errSecAllocate;
                } else {
                    int added = 0;
                    for (CFIndex j = 0; j < CFArrayGetCount(want); j++) {
                        CFStringRef pid = (CFStringRef)CFArrayGetValueAtIndex(want, j);
                        if (CFStringGetLength(pid) == 0 ||
                            CFArrayContainsValue(next, CFRangeMake(0, CFArrayGetCount(next)), pid)) {
                            continue;
                        }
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
                        if (s == errSecSuccess) {
                            changed = 1;
                        }
                    }
                }
            }
            if (parts) {
                CFRelease(parts);
            }
            if (apps) {
                CFRelease(apps);
            }
            if (desc) {
                CFRelease(desc);
            }
            if (s != errSecSuccess) {
                break;
            }
        }
        CFRelease(acls);
    }
    CFRelease(want);
    if (s == errSecSuccess && changed) {
        s = SecKeychainItemSetAccessWithPassword(item, access, pw_len, pw);
    }
    CFRelease(access);
    CFRelease(item);
    CFRelease(kc);
    return s;
}

OSStatus nk_login_password(const char *svc, const char *acct, void **data, UInt32 *len) {
    if (svc == NULL || acct == NULL || data == NULL || len == NULL) {
        return errSecParam;
    }
    *data = NULL;
    *len = 0;
    return SecKeychainFindGenericPassword(
        NULL,
        (UInt32)strlen(svc),
        svc,
        (UInt32)strlen(acct),
        acct,
        len,
        data,
        NULL
    );
}

OSStatus nk_read_noninteractive(const char *kc_path, const char *svc, const char *acct) {
    if (kc_path == NULL || svc == NULL || acct == NULL) {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainOpen(kc_path, &kc);
    if (s != errSecSuccess) {
        return s;
    }
    Boolean prev = true;
    SecKeychainGetUserInteractionAllowed(&prev);
    SecKeychainSetUserInteractionAllowed(false);
    void *data = NULL;
    UInt32 len = 0;
    s = SecKeychainFindGenericPassword(
        kc,
        (UInt32)strlen(svc),
        svc,
        (UInt32)strlen(acct),
        acct,
        &len,
        &data,
        NULL
    );
    SecKeychainSetUserInteractionAllowed(prev);
    if (data != NULL) {
        nk_free_keychain_content(data, len);
    }
    CFRelease(kc);
    return s;
}

static int nk_created_by(SecKeychainItemRef item, CFStringRef creator, OSStatus *status) {
    SecAccessRef access = NULL;
    *status = SecKeychainItemCopyAccess(item, &access);
    if (*status != errSecSuccess) {
        return 0;
    }
    int trusted = 0;
    CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationPartitionID);
    /* macOS sets exactly one. More would mean that someone added their own. */
    if (acls != NULL && CFArrayGetCount(acls) == 1) {
        CFArrayRef apps = NULL;
        CFStringRef desc = NULL;
        SecKeychainPromptSelector sel = 0;
        if (SecACLCopyContents((SecACLRef)CFArrayGetValueAtIndex(acls, 0), &apps, &desc, &sel) == errSecSuccess) {
            CFArrayRef parts = desc ? nk_partitions(desc) : NULL;
            if (parts != NULL) {
                CFIndex n = CFArrayGetCount(parts);
                trusted = n > 0 && CFEqual(CFArrayGetValueAtIndex(parts, 0), creator);
                /* nokey itself only ever appends its own builds. */
                for (CFIndex i = 1; trusted && i < n; i++) {
                    CFTypeRef p = CFArrayGetValueAtIndex(parts, i);
                    trusted = CFGetTypeID(p) == CFStringGetTypeID() &&
                        (CFEqual(p, creator) || CFStringHasPrefix((CFStringRef)p, CFSTR("cdhash:")));
                }
                CFRelease(parts);
            }
            if (apps) CFRelease(apps);
            if (desc) CFRelease(desc);
        }
    }
    if (acls) CFRelease(acls);
    CFRelease(access);
    return trusted;
}

OSStatus nk_read_if_created_by(
    const char *kc_path,
    const char *svc,
    const char *acct,
    const char *creator,
    int *trusted,
    void **data,
    UInt32 *len
) {
    if (creator == NULL || trusted == NULL || data == NULL || len == NULL) {
        return errSecParam;
    }
    *trusted = 0;
    *data = NULL;
    *len = 0;
    CFStringRef want = CFStringCreateWithCString(NULL, creator, kCFStringEncodingUTF8);
    if (want == NULL) {
        return errSecAllocate;
    }
    SecKeychainRef kc = NULL;
    SecKeychainItemRef item = NULL;
    OSStatus s = nk_find_item(kc_path, svc, acct, &kc, &item);
    if (s != errSecSuccess) {
        CFRelease(want);
        return s;
    }
    /* Both steps use the same item reference, so a swap in between fails. */
    *trusted = nk_created_by(item, want, &s);
    if (s == errSecSuccess && *trusted) {
        s = SecKeychainItemCopyContent(item, NULL, NULL, len, data);
    }
    CFRelease(want);
    CFRelease(item);
    CFRelease(kc);
    return s;
}

int nk_login_keychain_path(char *out, size_t out_len) {
    const struct passwd *pw = getpwuid(getuid());
    if (out == NULL || pw == NULL || pw->pw_dir == NULL) {
        return 0;
    }
    int n = snprintf(out, out_len, "%s/Library/Keychains/login.keychain-db", pw->pw_dir);
    return n > 0 && (size_t)n < out_len;
}
