package winupd

import (
	"fmt"
	"unicode/utf16"
	"unsafe"
)

// VARIANT type tags used by the Windows Update objects.
const (
	vtEmpty    = 0
	vtNull     = 1
	vtI4       = 3
	vtDate     = 7
	vtBSTR     = 8
	vtDispatch = 9
	vtBool     = 11
	vtDecimal  = 14
)

// variant is the 64-bit Windows VARIANT: 8 bytes of type/reserved and 16 bytes of value.
// The size check below is deliberately a compile-time error on any other layout.
type variant struct {
	VT       uint16
	reserved [6]byte
	Val      uintptr
	Val2     uintptr
}

const variantSize = unsafe.Sizeof(variant{})

var (
	_ [variantSize - 24]byte
	_ [24 - variantSize]byte
)

func variantData(v *variant) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(v)), 16)
}

func (v *variant) stringValue() (string, error) {
	switch v.VT {
	case vtEmpty, vtNull:
		return "", nil
	case vtBSTR:
		p := *(*unsafe.Pointer)(unsafe.Pointer(&v.Val))
		if p == nil {
			return "", nil
		}
		n := *(*uint32)(unsafe.Add(p, -4))
		if n == 0 || n > 1<<20 {
			return "", nil
		}
		u := unsafe.Slice((*uint16)(p), n/2)
		return string(utf16.Decode(u)), nil
	default:
		return "", fmt.Errorf("Windows Update returned an unexpected VARIANT type %d", v.VT)
	}
}

func (v *variant) intValue() (int32, error) {
	switch v.VT {
	case vtEmpty, vtNull:
		return 0, nil
	case vtI4:
		return *(*int32)(unsafe.Pointer(&v.Val)), nil
	default:
		return 0, fmt.Errorf("Windows Update returned an unexpected VARIANT type %d", v.VT)
	}
}

func (v *variant) boolValue() (bool, error) {
	switch v.VT {
	case vtEmpty, vtNull:
		return false, nil
	case vtBool:
		return *(*int16)(unsafe.Pointer(&v.Val)) != 0, nil
	default:
		return false, fmt.Errorf("Windows Update returned an unexpected VARIANT type %d", v.VT)
	}
}

func (v *variant) dateValue() (float64, error) {
	switch v.VT {
	case vtEmpty, vtNull:
		return 0, nil
	case vtDate:
		return *(*float64)(unsafe.Pointer(&v.Val)), nil
	default:
		return 0, fmt.Errorf("Windows Update returned an unexpected VARIANT type %d", v.VT)
	}
}

// decimalValue reads a DECIMAL stored over the 16-byte union of the VARIANT.
func (v *variant) decimalValue() (int64, error) {
	switch v.VT {
	case vtEmpty, vtNull:
		return 0, nil
	case vtDecimal:
		raw := variantData(v)
		lo := uint64(raw[8]) | uint64(raw[9])<<8 | uint64(raw[10])<<16 | uint64(raw[11])<<24 |
			uint64(raw[12])<<32 | uint64(raw[13])<<40 | uint64(raw[14])<<48 | uint64(raw[15])<<56
		hi := uint32(raw[4]) | uint32(raw[5])<<8 | uint32(raw[6])<<16 | uint32(raw[7])<<24
		scale := raw[2]
		sign := raw[3]
		var n uint64
		if hi != 0 || lo > 1<<53 {
			n = 1 << 53
		} else {
			n = lo
		}
		for i := uint8(0); i < scale && i < 18; i++ {
			n /= 10
		}
		if sign != 0 {
			if n > 1<<53 {
				n = 1 << 53
			}
			return -int64(n), nil
		}
		return int64(n), nil
	default:
		return 0, fmt.Errorf("Windows Update returned an unexpected VARIANT type %d", v.VT)
	}
}

func (v *variant) isNull() bool { return v.VT == vtEmpty || v.VT == vtNull }

func vInt32(n int32) variant {
	v := variant{VT: vtI4}
	*(*int32)(unsafe.Pointer(&v.Val)) = n
	return v
}

func vBool(b bool) variant {
	v := variant{VT: vtBool}
	if b {
		*(*int16)(unsafe.Pointer(&v.Val)) = -1
	}
	return v
}

func vDispatchPointer(p unsafe.Pointer) variant {
	v := variant{VT: vtDispatch}
	*(*unsafe.Pointer)(unsafe.Pointer(&v.Val)) = p
	return v
}
