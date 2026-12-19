package main

import (
	"errors"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	keychainService      = "croton-mcp upload"
	errSecItemNotFound   = -25300
	cfStringEncodingUTF8 = 0x08000100
)

var errKeychainWrite = errors.New("macOS Keychain write failed")

type security struct {
	createString     func(alloc uintptr, bytes *byte, length int, encoding uint32, external bool) uintptr
	createData       func(alloc uintptr, bytes *byte, length int) uintptr
	dataLength       func(data uintptr) int
	dataBytes        func(data uintptr) *byte
	createDictionary func(alloc uintptr, keys, values *uintptr, count int, keyCallBacks, valueCallBacks uintptr) uintptr
	release          func(object uintptr)
	copyMatching     func(query uintptr, result *uintptr) int32
	update           func(query, attributes uintptr) int32
	add              func(attributes uintptr, result *uintptr) int32
	delete           func(query uintptr) int32

	keyCallBacks, valueCallBacks                                      uintptr
	class, genericPassword, service, account, synchronizable, cfFalse uintptr
	accessible, thisDeviceOnly, valueData, returnData, cfTrue         uintptr
	matchLimit, matchOne                                              uintptr
}

// The frameworks are loaded at run time, so cgo-free builds can use them.
var loadSecurity = sync.OnceValue(func() *security {
	cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil
	}
	sec, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil
	}

	ok := true
	symbol := func(library uintptr, name string) uintptr {
		address, err := purego.Dlsym(library, name)
		ok = ok && err == nil && address != 0
		return address
	}
	function := func(fn any, library uintptr, name string) {
		if address := symbol(library, name); address != 0 {
			purego.RegisterFunc(fn, address)
		}
	}
	// Constants such as kSecClass are exported CFTypeRef variables.
	constant := func(library uintptr, name string) uintptr {
		address := symbol(library, name)
		if address == 0 {
			return 0
		}
		value := **(**uintptr)(unsafe.Pointer(&address))
		ok = ok && value != 0
		return value
	}

	s := &security{}
	function(&s.createString, cf, "CFStringCreateWithBytes")
	function(&s.createData, cf, "CFDataCreate")
	function(&s.dataLength, cf, "CFDataGetLength")
	function(&s.dataBytes, cf, "CFDataGetBytePtr")
	function(&s.createDictionary, cf, "CFDictionaryCreate")
	function(&s.release, cf, "CFRelease")
	function(&s.copyMatching, sec, "SecItemCopyMatching")
	function(&s.update, sec, "SecItemUpdate")
	function(&s.add, sec, "SecItemAdd")
	function(&s.delete, sec, "SecItemDelete")
	s.keyCallBacks = symbol(cf, "kCFTypeDictionaryKeyCallBacks")
	s.valueCallBacks = symbol(cf, "kCFTypeDictionaryValueCallBacks")
	s.cfTrue, s.cfFalse = constant(cf, "kCFBooleanTrue"), constant(cf, "kCFBooleanFalse")
	s.class, s.genericPassword = constant(sec, "kSecClass"), constant(sec, "kSecClassGenericPassword")
	s.service, s.account = constant(sec, "kSecAttrService"), constant(sec, "kSecAttrAccount")
	s.synchronizable = constant(sec, "kSecAttrSynchronizable")
	s.accessible, s.thisDeviceOnly = constant(sec, "kSecAttrAccessible"), constant(sec, "kSecAttrAccessibleWhenUnlockedThisDeviceOnly")
	s.valueData, s.returnData = constant(sec, "kSecValueData"), constant(sec, "kSecReturnData")
	s.matchLimit, s.matchOne = constant(sec, "kSecMatchLimit"), constant(sec, "kSecMatchLimitOne")
	if !ok {
		return nil
	}
	return s
})

// loginKeychain keeps generic password items in the login keychain, marked
// non-syncing and for this device only.
type loginKeychain struct{ *security }

func openKeychain() (keychain, error) {
	s := loadSecurity()
	if s == nil {
		return nil, errKeychainUnavailable
	}
	return loginKeychain{s}, nil
}

func (k loginKeychain) load(account string) ([]byte, error) {
	query := k.item(account, k.returnData, k.cfTrue, k.matchLimit, k.matchOne)
	if query == 0 {
		return nil, errKeychainUnavailable
	}
	defer k.release(query)

	var data uintptr
	switch k.copyMatching(query, &data) {
	case 0:
	case errSecItemNotFound:
		return nil, errKeychainMissing
	default:
		return nil, errKeychainUnavailable
	}
	if data == 0 {
		return nil, errKeychainUnavailable
	}
	defer k.release(data)

	length := k.dataLength(data)
	bytes := k.dataBytes(data)
	if length <= 0 || length > 64<<10 || bytes == nil {
		return nil, errKeychainUnavailable
	}
	return append([]byte(nil), unsafe.Slice(bytes, length)...), nil
}

func (k loginKeychain) store(account string, data []byte) error {
	if len(data) == 0 {
		return errKeychainWrite
	}
	value := k.createData(0, unsafe.SliceData(data), len(data))
	if value == 0 {
		return errKeychainWrite
	}
	defer k.release(value)

	query, attributes := k.item(account), k.dictionary(k.valueData, value, k.accessible, k.thisDeviceOnly)
	defer k.releaseAll(query, attributes)
	if query == 0 || attributes == 0 {
		return errKeychainWrite
	}

	status := k.update(query, attributes)
	if status == errSecItemNotFound {
		item := k.item(account, k.valueData, value, k.accessible, k.thisDeviceOnly)
		if item == 0 {
			return errKeychainWrite
		}
		defer k.release(item)
		status = k.add(item, nil)
	}
	if status != 0 {
		return errKeychainWrite
	}
	return nil
}

func (k loginKeychain) remove(account string) error {
	query := k.item(account)
	if query == 0 {
		return errKeychainWrite
	}
	defer k.release(query)

	switch k.delete(query) {
	case 0:
		return nil
	case errSecItemNotFound:
		return errKeychainMissing
	default:
		return errKeychainWrite
	}
}

// item selects this account's non-syncing upload item, with extra key and
// value pairs.
func (k loginKeychain) item(account string, extra ...uintptr) uintptr {
	service, name := k.text(keychainService), k.text(account)
	defer k.releaseAll(service, name)
	if service == 0 || name == 0 {
		return 0
	}
	return k.dictionary(append([]uintptr{k.class, k.genericPassword, k.service, service, k.account, name, k.synchronizable, k.cfFalse}, extra...)...)
}

// dictionary retains its alternating keys and values.
func (k loginKeychain) dictionary(pairs ...uintptr) uintptr {
	var keys, values []uintptr
	for i := 0; i+1 < len(pairs); i += 2 {
		keys, values = append(keys, pairs[i]), append(values, pairs[i+1])
	}
	return k.createDictionary(0, &keys[0], &values[0], len(keys), k.keyCallBacks, k.valueCallBacks)
}

func (k loginKeychain) text(s string) uintptr {
	return k.createString(0, unsafe.StringData(s), len(s), cfStringEncodingUTF8, false)
}

func (k loginKeychain) releaseAll(objects ...uintptr) {
	for _, object := range objects {
		if object != 0 {
			k.release(object)
		}
	}
}
