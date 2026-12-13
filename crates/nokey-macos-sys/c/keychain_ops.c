#define __STDC_WANT_LIB_EXT1__ 1
#include "nokey_macos.h"

#include <stdlib.h>
#include <string.h>

void nk_zero_mem(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
#ifdef __STDC_LIB_EXT1__
    memset_s(ptr, len, 0, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
#endif
}

void nk_free_bytes(void *ptr, size_t len) {
    if (ptr != NULL) {
        nk_zero_mem(ptr, len);
        free(ptr);
    }
}

void nk_free_keychain_content(void *data, UInt32 len) {
    if (data != NULL) {
        nk_zero_mem(data, (size_t)len);
        SecKeychainItemFreeContent(NULL, data);
    }
}

void nk_free_string(char *ptr) {
    free(ptr);
}

void nk_free_string_list(char **list, size_t count) {
    if (list == NULL) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free(list[i]);
    }
    free(list);
}

int nk_osstatus_message(OSStatus status, char *out, size_t out_len) {
    if (out == NULL || out_len == 0) {
        return 0;
    }
    out[0] = '\0';
    CFStringRef msg = SecCopyErrorMessageString(status, NULL);
    if (msg == NULL) {
        return 0;
    }
    Boolean ok = CFStringGetCString(msg, out, (CFIndex)out_len, kCFStringEncodingUTF8);
    CFRelease(msg);
    if (!ok) {
        out[0] = '\0';
        return 0;
    }
    return 1;
}

static char *nk_cfstring_to_cstr(CFStringRef s) {
    if (s == NULL) {
        return NULL;
    }
    CFIndex len = CFStringGetLength(s);
    CFIndex maxSize = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
    if (maxSize <= 0) {
        return NULL;
    }
    char *buf = (char *)malloc((size_t)maxSize);
    if (buf == NULL) {
        return NULL;
    }
    if (!CFStringGetCString(s, buf, maxSize, kCFStringEncodingUTF8)) {
        free(buf);
        return NULL;
    }
    return buf;
}

static CFTypeRef nk_sync_value(int synchronizable) {
    switch (synchronizable) {
        case NK_SYNC_ANY:
            return kSecAttrSynchronizableAny;
        case NK_SYNC_YES:
            return kCFBooleanTrue;
        case NK_SYNC_NO:
            return kCFBooleanFalse;
        default:
            return NULL;
    }
}

static CFTypeRef nk_accessible_value(int accessible) {
    switch (accessible) {
        case NK_ACCESSIBLE_WHEN_UNLOCKED:
            return kSecAttrAccessibleWhenUnlocked;
        case NK_ACCESSIBLE_AFTER_FIRST_UNLOCK:
            return kSecAttrAccessibleAfterFirstUnlock;
        case NK_ACCESSIBLE_ALWAYS:
            return kSecAttrAccessibleAlways;
        case NK_ACCESSIBLE_WHEN_PASSCODE_SET_DEVICE_ONLY:
            return kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly;
        case NK_ACCESSIBLE_WHEN_UNLOCKED_DEVICE_ONLY:
            return kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
        case NK_ACCESSIBLE_AFTER_FIRST_UNLOCK_DEVICE_ONLY:
            return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
        case NK_ACCESSIBLE_ALWAYS_DEVICE_ONLY:
            return kSecAttrAccessibleAlwaysThisDeviceOnly;
        default:
            return NULL;
    }
}

static OSStatus nk_open_search_list(
    const char *kc_path,
    int check_status,
    SecKeychainRef *kc_out,
    CFArrayRef *list_out
) {
    *kc_out = NULL;
    if (list_out != NULL) {
        *list_out = NULL;
    }
    if (kc_path == NULL || kc_path[0] == '\0') {
        return errSecSuccess;
    }
    OSStatus s = SecKeychainOpen(kc_path, kc_out);
    if (s != errSecSuccess) {
        return s;
    }
    if (check_status) {
        SecKeychainStatus status = 0;
        s = SecKeychainGetStatus(*kc_out, &status);
        if (s != errSecSuccess) {
            CFRelease(*kc_out);
            *kc_out = NULL;
            return s;
        }
    }
    if (list_out != NULL) {
        const void *vals[] = {*kc_out};
        *list_out = CFArrayCreate(NULL, vals, 1, &kCFTypeArrayCallBacks);
        if (*list_out == NULL) {
            CFRelease(*kc_out);
            *kc_out = NULL;
            return errSecAllocate;
        }
    }
    return errSecSuccess;
}

OSStatus nk_keychain_unlocked(const char *path, int *unlocked_out) {
    if (unlocked_out == NULL) {
        return errSecParam;
    }
    *unlocked_out = 0;
    if (path == NULL || path[0] == '\0') {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainOpen(path, &kc);
    if (s != errSecSuccess) {
        return s;
    }
    SecKeychainStatus status = 0;
    s = SecKeychainGetStatus(kc, &status);
    CFRelease(kc);
    if (s == errSecSuccess && (status & kSecUnlockStateStatus) != 0) {
        *unlocked_out = 1;
    }
    return s;
}

OSStatus nk_keychain_status(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainOpen(path, &kc);
    if (s != errSecSuccess) {
        return s;
    }
    SecKeychainStatus status = 0;
    s = SecKeychainGetStatus(kc, &status);
    CFRelease(kc);
    return s;
}

OSStatus nk_keychain_create(const char *path, const void *pw, UInt32 pw_len, int prompt_user) {
    if (path == NULL || path[0] == '\0') {
        return errSecParam;
    }
    if (!prompt_user && pw == NULL && pw_len > 0) {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    OSStatus s;
    if (prompt_user) {
        s = SecKeychainCreate(path, 0, NULL, true, NULL, &kc);
    } else {
        s = SecKeychainCreate(path, pw_len, pw, false, NULL, &kc);
    }
    if (kc != NULL) {
        CFRelease(kc);
    }
    return s;
}

OSStatus nk_keychain_unlock(const char *path, const void *pw, UInt32 pw_len) {
    if (path == NULL || path[0] == '\0' || (pw == NULL && pw_len > 0)) {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainOpen(path, &kc);
    if (s != errSecSuccess) {
        return s;
    }
    s = SecKeychainUnlock(kc, pw_len, pw, true);
    CFRelease(kc);
    return s;
}

OSStatus nk_keychain_lock(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainOpen(path, &kc);
    if (s != errSecSuccess) {
        return s;
    }
    s = SecKeychainLock(kc);
    CFRelease(kc);
    return s;
}

OSStatus nk_keychain_delete(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return errSecParam;
    }
    SecKeychainRef kc = NULL;
    OSStatus s = SecKeychainOpen(path, &kc);
    if (s != errSecSuccess) {
        return s;
    }
    SecKeychainStatus status = 0;
    s = SecKeychainGetStatus(kc, &status);
    if (s == errSecSuccess) {
        s = SecKeychainDelete(kc);
    }
    CFRelease(kc);
    return s;
}

OSStatus nk_item_get(
    const char *kc_path,
    const char *svc,
    const char *acct,
    int return_data,
    void **data_out,
    UInt32 *data_len_out,
    char **label_out,
    char **desc_out
) {
    if (svc == NULL || acct == NULL) {
        return errSecParam;
    }
    if (data_out != NULL) {
        *data_out = NULL;
    }
    if (data_len_out != NULL) {
        *data_len_out = 0;
    }
    if (label_out != NULL) {
        *label_out = NULL;
    }
    if (desc_out != NULL) {
        *desc_out = NULL;
    }

    SecKeychainRef kc = NULL;
    CFArrayRef searchList = NULL;
    OSStatus s = nk_open_search_list(kc_path, 0, &kc, &searchList);
    if (s != errSecSuccess) {
        return s;
    }

    CFStringRef cfSvc = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
    CFStringRef cfAcct = CFStringCreateWithCString(NULL, acct, kCFStringEncodingUTF8);
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        NULL,
        0,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    if (cfSvc == NULL || cfAcct == NULL || query == NULL) {
        if (query) CFRelease(query);
        if (cfAcct) CFRelease(cfAcct);
        if (cfSvc) CFRelease(cfSvc);
        if (searchList) CFRelease(searchList);
        if (kc) CFRelease(kc);
        return errSecAllocate;
    }

    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, cfSvc);
    CFDictionarySetValue(query, kSecAttrAccount, cfAcct);
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);
    CFDictionarySetValue(query, kSecReturnAttributes, kCFBooleanTrue);
    CFDictionarySetValue(query, kSecReturnData, return_data ? kCFBooleanTrue : kCFBooleanFalse);
    if (searchList != NULL) {
        CFDictionarySetValue(query, kSecMatchSearchList, searchList);
    }

    CFTypeRef result = NULL;
    s = SecItemCopyMatching(query, &result);
    CFRelease(query);
    CFRelease(cfAcct);
    CFRelease(cfSvc);
    if (searchList) CFRelease(searchList);
    if (kc) CFRelease(kc);

    if (s != errSecSuccess) {
        if (result) CFRelease(result);
        return s;
    }
    if (result == NULL) {
        return errSecItemNotFound;
    }

    CFDictionaryRef dict = NULL;
    if (CFGetTypeID(result) == CFDictionaryGetTypeID()) {
        dict = (CFDictionaryRef)result;
    } else if (CFGetTypeID(result) == CFArrayGetTypeID()) {
        CFArrayRef arr = (CFArrayRef)result;
        if (CFArrayGetCount(arr) == 0) {
            CFRelease(result);
            return errSecItemNotFound;
        }
        CFTypeRef first = CFArrayGetValueAtIndex(arr, 0);
        if (first == NULL || CFGetTypeID(first) != CFDictionaryGetTypeID()) {
            CFRelease(result);
            return errSecDecode;
        }
        dict = (CFDictionaryRef)first;
    } else {
        CFRelease(result);
        return errSecDecode;
    }

    if (return_data && data_out != NULL && data_len_out != NULL) {
        CFTypeRef vData = CFDictionaryGetValue(dict, kSecValueData);
        if (vData != NULL && CFGetTypeID(vData) == CFDataGetTypeID()) {
            CFDataRef d = (CFDataRef)vData;
            CFIndex dLen = CFDataGetLength(d);
            if (dLen > 0) {
                void *copy = malloc((size_t)dLen);
                if (copy == NULL) {
                    CFRelease(result);
                    return errSecAllocate;
                }
                memcpy(copy, CFDataGetBytePtr(d), (size_t)dLen);
                *data_out = copy;
                *data_len_out = (UInt32)dLen;
            }
        }
    }
    if (label_out != NULL) {
        CFTypeRef vLabel = CFDictionaryGetValue(dict, kSecAttrLabel);
        if (vLabel != NULL && CFGetTypeID(vLabel) == CFStringGetTypeID()) {
            *label_out = nk_cfstring_to_cstr((CFStringRef)vLabel);
        }
    }
    if (desc_out != NULL) {
        CFTypeRef vDesc = CFDictionaryGetValue(dict, kSecAttrDescription);
        if (vDesc != NULL && CFGetTypeID(vDesc) == CFStringGetTypeID()) {
            *desc_out = nk_cfstring_to_cstr((CFStringRef)vDesc);
        }
    }

    CFRelease(result);
    return errSecSuccess;
}

OSStatus nk_item_set(
    const char *kc_path,
    const char *svc,
    const char *acct,
    const char *label,
    const char *desc,
    const void *data,
    UInt32 data_len,
    int synchronizable,
    int accessible,
    int trust_mode
) {
    if (svc == NULL || acct == NULL || (data == NULL && data_len > 0)) {
        return errSecParam;
    }

    SecKeychainRef kc = NULL;
    CFArrayRef searchList = NULL;
    OSStatus s = nk_open_search_list(kc_path, 0, &kc, &searchList);
    if (s != errSecSuccess) {
        return s;
    }

    CFStringRef cfSvc = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
    CFStringRef cfAcct = CFStringCreateWithCString(NULL, acct, kCFStringEncodingUTF8);
    CFStringRef cfLabel = (label != NULL && label[0] != '\0')
        ? CFStringCreateWithCString(NULL, label, kCFStringEncodingUTF8)
        : NULL;
    CFStringRef cfDesc = (desc != NULL && desc[0] != '\0')
        ? CFStringCreateWithCString(NULL, desc, kCFStringEncodingUTF8)
        : NULL;
    CFDataRef cfData = CFDataCreate(NULL, (const UInt8 *)(data != NULL ? data : ""), (CFIndex)data_len);

    if (cfSvc == NULL || cfAcct == NULL || cfData == NULL ||
        (label != NULL && label[0] != '\0' && cfLabel == NULL) ||
        (desc != NULL && desc[0] != '\0' && cfDesc == NULL)) {
        if (cfData) CFRelease(cfData);
        if (cfDesc) CFRelease(cfDesc);
        if (cfLabel) CFRelease(cfLabel);
        if (cfAcct) CFRelease(cfAcct);
        if (cfSvc) CFRelease(cfSvc);
        if (searchList) CFRelease(searchList);
        if (kc) CFRelease(kc);
        return errSecAllocate;
    }

    SecAccessRef access = NULL;
    if (trust_mode == NK_TRUST_SELF || trust_mode == NK_TRUST_EMPTY) {
        CFStringRef accessLabel = cfLabel != NULL ? cfLabel : cfAcct;
        CFArrayRef trustedApps = NULL;
        if (trust_mode == NK_TRUST_EMPTY) {
            trustedApps = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
            if (trustedApps == NULL) {
                CFRelease(cfData);
                if (cfDesc) CFRelease(cfDesc);
                if (cfLabel) CFRelease(cfLabel);
                CFRelease(cfAcct);
                CFRelease(cfSvc);
                if (searchList) CFRelease(searchList);
                if (kc) CFRelease(kc);
                return errSecAllocate;
            }
        }
        s = SecAccessCreate(accessLabel, trustedApps, &access);
        if (trustedApps != NULL) {
            CFRelease(trustedApps);
        }
        if (s != errSecSuccess) {
            CFRelease(cfData);
            if (cfDesc) CFRelease(cfDesc);
            if (cfLabel) CFRelease(cfLabel);
            CFRelease(cfAcct);
            CFRelease(cfSvc);
            if (searchList) CFRelease(searchList);
            if (kc) CFRelease(kc);
            return s;
        }
    }

    CFMutableDictionaryRef addDict = CFDictionaryCreateMutable(
        NULL,
        0,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    if (addDict == NULL) {
        if (access) CFRelease(access);
        CFRelease(cfData);
        if (cfDesc) CFRelease(cfDesc);
        if (cfLabel) CFRelease(cfLabel);
        CFRelease(cfAcct);
        CFRelease(cfSvc);
        if (searchList) CFRelease(searchList);
        if (kc) CFRelease(kc);
        return errSecAllocate;
    }

    CFDictionarySetValue(addDict, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(addDict, kSecAttrService, cfSvc);
    CFDictionarySetValue(addDict, kSecAttrAccount, cfAcct);
    CFDictionarySetValue(addDict, kSecValueData, cfData);
    if (cfLabel != NULL) {
        CFDictionarySetValue(addDict, kSecAttrLabel, cfLabel);
    }
    if (cfDesc != NULL) {
        CFDictionarySetValue(addDict, kSecAttrDescription, cfDesc);
    }
    if (kc != NULL) {
        CFDictionarySetValue(addDict, kSecUseKeychain, kc);
    }
    CFTypeRef syncVal = nk_sync_value(synchronizable);
    if (syncVal != NULL) {
        CFDictionarySetValue(addDict, kSecAttrSynchronizable, syncVal);
    }
    CFTypeRef accVal = nk_accessible_value(accessible);
    if (accVal != NULL) {
        CFDictionarySetValue(addDict, kSecAttrAccessible, accVal);
    }
    if (access != NULL) {
        CFDictionarySetValue(addDict, kSecAttrAccess, access);
    }

    s = SecItemAdd(addDict, NULL);
    CFRelease(addDict);
    if (access != NULL) {
        CFRelease(access);
        access = NULL;
    }

    if (s == errSecDuplicateItem) {
        /* SecItemUpdate query uses kSecMatchSearchList (never kSecUseKeychain),
         * and updateDict MUST omit kSecClass, kSecUseKeychain, and kSecAttrAccess
         * (passing kSecAttrAccess triggers repeated macOS ACL prompts). */
        CFMutableDictionaryRef updateQuery = CFDictionaryCreateMutable(
            NULL,
            0,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks
        );
        CFMutableDictionaryRef updateAttrs = CFDictionaryCreateMutable(
            NULL,
            0,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks
        );
        if (updateQuery == NULL || updateAttrs == NULL) {
            if (updateQuery) CFRelease(updateQuery);
            if (updateAttrs) CFRelease(updateAttrs);
            s = errSecAllocate;
        } else {
            CFDictionarySetValue(updateQuery, kSecClass, kSecClassGenericPassword);
            CFDictionarySetValue(updateQuery, kSecAttrService, cfSvc);
            CFDictionarySetValue(updateQuery, kSecAttrAccount, cfAcct);
            if (searchList != NULL) {
                CFDictionarySetValue(updateQuery, kSecMatchSearchList, searchList);
            }

            CFDictionarySetValue(updateAttrs, kSecAttrService, cfSvc);
            CFDictionarySetValue(updateAttrs, kSecAttrAccount, cfAcct);
            CFDictionarySetValue(updateAttrs, kSecValueData, cfData);
            if (cfLabel != NULL) {
                CFDictionarySetValue(updateAttrs, kSecAttrLabel, cfLabel);
            }
            if (cfDesc != NULL) {
                CFDictionarySetValue(updateAttrs, kSecAttrDescription, cfDesc);
            }
            if (syncVal != NULL) {
                CFDictionarySetValue(updateAttrs, kSecAttrSynchronizable, syncVal);
            }
            if (accVal != NULL) {
                CFDictionarySetValue(updateAttrs, kSecAttrAccessible, accVal);
            }

            s = SecItemUpdate(updateQuery, updateAttrs);
            CFRelease(updateQuery);
            CFRelease(updateAttrs);
        }
    }

    CFRelease(cfData);
    if (cfDesc) CFRelease(cfDesc);
    if (cfLabel) CFRelease(cfLabel);
    CFRelease(cfAcct);
    CFRelease(cfSvc);
    if (searchList) CFRelease(searchList);
    if (kc) CFRelease(kc);
    return s;
}

OSStatus nk_item_delete(const char *kc_path, const char *svc, const char *acct) {
    if (svc == NULL || acct == NULL) {
        return errSecParam;
    }

    SecKeychainRef kc = NULL;
    CFArrayRef searchList = NULL;
    OSStatus s = nk_open_search_list(kc_path, 1, &kc, &searchList);
    if (s != errSecSuccess) {
        return s;
    }

    CFStringRef cfSvc = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
    CFStringRef cfAcct = CFStringCreateWithCString(NULL, acct, kCFStringEncodingUTF8);
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        NULL,
        0,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    if (cfSvc == NULL || cfAcct == NULL || query == NULL) {
        if (query) CFRelease(query);
        if (cfAcct) CFRelease(cfAcct);
        if (cfSvc) CFRelease(cfSvc);
        if (searchList) CFRelease(searchList);
        if (kc) CFRelease(kc);
        return errSecAllocate;
    }

    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, cfSvc);
    CFDictionarySetValue(query, kSecAttrAccount, cfAcct);
    if (searchList != NULL) {
        CFDictionarySetValue(query, kSecMatchSearchList, searchList);
    }

    s = SecItemDelete(query);
    CFRelease(query);
    CFRelease(cfAcct);
    CFRelease(cfSvc);
    if (searchList) CFRelease(searchList);
    if (kc) CFRelease(kc);
    return s;
}

OSStatus nk_item_list(
    const char *kc_path,
    const char *svc,
    char ***accounts_out,
    size_t *count_out
) {
    if (svc == NULL || accounts_out == NULL || count_out == NULL) {
        return errSecParam;
    }
    *accounts_out = NULL;
    *count_out = 0;

    SecKeychainRef kc = NULL;
    CFArrayRef searchList = NULL;
    OSStatus s = nk_open_search_list(kc_path, 1, &kc, &searchList);
    if (s != errSecSuccess) {
        return s;
    }

    CFStringRef cfSvc = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(
        NULL,
        0,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    if (cfSvc == NULL || query == NULL) {
        if (query) CFRelease(query);
        if (cfSvc) CFRelease(cfSvc);
        if (searchList) CFRelease(searchList);
        if (kc) CFRelease(kc);
        return errSecAllocate;
    }

    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, cfSvc);
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitAll);
    CFDictionarySetValue(query, kSecReturnAttributes, kCFBooleanTrue);
    if (searchList != NULL) {
        CFDictionarySetValue(query, kSecMatchSearchList, searchList);
    }

    CFTypeRef result = NULL;
    s = SecItemCopyMatching(query, &result);
    CFRelease(query);
    CFRelease(cfSvc);
    if (searchList) CFRelease(searchList);
    if (kc) CFRelease(kc);

    if (s != errSecSuccess) {
        if (result) CFRelease(result);
        return s;
    }
    if (result == NULL) {
        return errSecItemNotFound;
    }

    if (CFGetTypeID(result) == CFDictionaryGetTypeID()) {
        CFTypeRef vAcct = CFDictionaryGetValue((CFDictionaryRef)result, kSecAttrAccount);
        if (vAcct != NULL && CFGetTypeID(vAcct) == CFStringGetTypeID()) {
            char *acctStr = nk_cfstring_to_cstr((CFStringRef)vAcct);
            if (acctStr == NULL) {
                CFRelease(result);
                return errSecAllocate;
            }
            char **arr = (char **)malloc(sizeof(char *));
            if (arr == NULL) {
                free(acctStr);
                CFRelease(result);
                return errSecAllocate;
            }
            arr[0] = acctStr;
            *accounts_out = arr;
            *count_out = 1;
        }
        CFRelease(result);
        return errSecSuccess;
    }

    if (CFGetTypeID(result) != CFArrayGetTypeID()) {
        CFRelease(result);
        return errSecDecode;
    }

    CFArrayRef items = (CFArrayRef)result;
    CFIndex total = CFArrayGetCount(items);
    if (total == 0) {
        CFRelease(result);
        return errSecSuccess;
    }

    char **arr = (char **)calloc((size_t)total, sizeof(char *));
    if (arr == NULL) {
        CFRelease(result);
        return errSecAllocate;
    }

    size_t n = 0;
    for (CFIndex i = 0; i < total; i++) {
        CFTypeRef elem = CFArrayGetValueAtIndex(items, i);
        if (elem == NULL || CFGetTypeID(elem) != CFDictionaryGetTypeID()) {
            continue;
        }
        CFTypeRef vAcct = CFDictionaryGetValue((CFDictionaryRef)elem, kSecAttrAccount);
        if (vAcct == NULL || CFGetTypeID(vAcct) != CFStringGetTypeID()) {
            continue;
        }
        char *acctStr = nk_cfstring_to_cstr((CFStringRef)vAcct);
        if (acctStr == NULL) {
            nk_free_string_list(arr, n);
            CFRelease(result);
            return errSecAllocate;
        }
        arr[n++] = acctStr;
    }

    CFRelease(result);
    if (n == 0) {
        free(arr);
        return errSecSuccess;
    }
    *accounts_out = arr;
    *count_out = n;
    return errSecSuccess;
}
