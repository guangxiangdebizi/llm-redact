// SPDX-License-Identifier: Apache-2.0
// Derived from AstrLink; see docs/PROVENANCE.md. Modified for this library.
package engine

import (
	"net"
	"net/url"
	"strings"
	"unicode"
)

func validPaymentCard(value string) bool {
	if !validPaymentCardGrouping(value) {
		return false
	}
	digits := decimalDigits(value)
	if len(digits) < 13 || len(digits) > 19 || allSameByte(digits) {
		return false
	}
	sum := 0
	parity := len(digits) % 2
	for index, digit := range digits {
		number := int(digit - '0')
		if index%2 == parity {
			number *= 2
			if number > 9 {
				number -= 9
			}
		}
		sum += number
	}
	return sum%10 == 0
}

func validPaymentCardGrouping(value string) bool {
	separator := " "
	if strings.Contains(value, "-") {
		if strings.Contains(value, " ") {
			return false
		}
		separator = "-"
	}
	groups := strings.Split(value, separator)
	if len(groups) == 1 {
		return true
	}
	// Luhn alone accepts roughly one in ten arbitrary digit sequences. SVG
	// coordinates must not become cards just because their digits concatenate
	// to a valid checksum. Accept common PAN layouts: groups of four, or 4-6-5
	// / 4-6-4. The digit count and checksum are still checked separately.
	if len(groups) == 3 && len(groups[0]) == 4 && len(groups[1]) == 6 {
		return len(groups[2]) == 4 || len(groups[2]) == 5
	}
	if len(groups) < 4 || len(groups) > 5 {
		return false
	}
	for _, group := range groups[:len(groups)-1] {
		if len(group) != 4 {
			return false
		}
	}
	last := groups[len(groups)-1]
	return len(last) >= 1 && len(last) <= 4
}

func validPaymentCardBoundary(value string, start, end int) bool {
	// Do not turn the fractional or integral part of a decimal into a card.
	if start >= 2 && value[start-1] == '.' && isDecimalByte(value[start-2]) {
		return false
	}
	return end+1 >= len(value) || value[end] != '.' || !isDecimalByte(value[end+1])
}

func isDecimalByte(value byte) bool {
	return value >= '0' && value <= '9'
}

func validEmailBoundary(value string, _, end int) bool {
	if end >= len(value) {
		return true
	}
	// Avoid accepting only the alphabetic prefix of a longer domain label or
	// version suffix. A sentence-ending dot is still outside the email span.
	if value[end] == '-' {
		return false
	}
	return value[end] != '.' || end+1 == len(value) ||
		!isIdentifierOrColon(value[end+1]) && value[end+1] != '-'
}

func validPhone(value string) bool {
	digits := decimalDigits(value)
	return len(digits) >= 10 && len(digits) <= 15 && !allSameByte(digits)
}

func validContextAccount(value string) bool {
	digits := decimalDigits(value)
	return len(digits) >= 8 && len(digits) <= 20 && !allSameByte(digits)
}

func validIBAN(value string) bool {
	compact := strings.ToUpper(strings.ReplaceAll(value, " ", ""))
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	rearranged := compact[4:] + compact[:4]
	remainder := 0
	for _, character := range rearranged {
		switch {
		case character >= '0' && character <= '9':
			remainder = (remainder*10 + int(character-'0')) % 97
		case character >= 'A' && character <= 'Z':
			number := int(character-'A') + 10
			remainder = (remainder*100 + number) % 97
		default:
			return false
		}
	}
	return remainder == 1
}

func validIPAddress(value string) bool {
	return net.ParseIP(value) != nil
}

func validIPv6Address(value string) bool {
	if net.ParseIP(value) == nil || !strings.Contains(value, ":") {
		return false
	}
	// A two-colon, letters-only fragment is common in source code
	// (for example std::vector or foo::bar). Prefer a conservative miss over
	// corrupting code under the default redact action.
	return strings.ContainsAny(value, "0123456789") ||
		strings.Count(value, ":") >= 4
}

// validBase64URLRunBoundary accepts a match only when it is the whole run of
// base64url characters around it.
func validBase64URLRunBoundary(value string, start, end int) bool {
	return (start == 0 || !isBase64URLByte(value[start-1])) &&
		(end == len(value) || !isBase64URLByte(value[end]))
}

func isBase64URLByte(value byte) bool {
	return value == '-' || value == '_' ||
		value >= '0' && value <= '9' ||
		value >= 'A' && value <= 'Z' ||
		value >= 'a' && value <= 'z'
}

func validIPv6Boundary(value string, start, end int) bool {
	if start > 0 && isIdentifierOrColon(value[start-1]) {
		return false
	}
	return end >= len(value) || !isIdentifierOrColon(value[end])
}

func isIdentifierOrColon(value byte) bool {
	return value == ':' || value == '_' ||
		value >= '0' && value <= '9' ||
		value >= 'A' && value <= 'Z' ||
		value >= 'a' && value <= 'z'
}

func validHTTPURL(value string) bool {
	value = strings.TrimRightFunc(value, func(character rune) bool {
		return strings.ContainsRune(".,;:!?)]}", character)
	})
	parsed, err := url.Parse(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != ""
}

func decimalDigits(value string) []byte {
	result := make([]byte, 0, len(value))
	for _, character := range value {
		if unicode.IsDigit(character) && character >= '0' && character <= '9' {
			result = append(result, byte(character))
		}
	}
	return result
}

func allSameByte(value []byte) bool {
	if len(value) == 0 {
		return true
	}
	for _, current := range value[1:] {
		if current != value[0] {
			return false
		}
	}
	return true
}
