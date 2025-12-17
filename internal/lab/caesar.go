package lab

import (
	"strings"
)

var (
	EngLower = "abcdefghijklmnopqrstuvwxyz"
	EngUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	RusLower = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
	RusUpper = "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ"
)

func EncryptCaesar(text string, shift int) string {
	return caesar(text, shift)
}

func DecryptCaesar(text string, shift int) string {
	return caesar(text, -shift)
}

func BreakCaesar(text string) []string {
	results := []string{}

	maxShift := max(len([]rune(EngLower)), len([]rune(RusLower)))
	for i := 1; i < maxShift; i++ {
		results = append(results, caesar(text, -i))
	}
	return results
}

func caesar(text string, shift int) string {
	var result strings.Builder

	for _, r := range text {
		switch {
		case strings.ContainsRune(EngLower, r):
			result.WriteRune(shiftRune(r, EngLower, shift))
		case strings.ContainsRune(EngUpper, r):
			result.WriteRune(shiftRune(r, EngUpper, shift))
		case strings.ContainsRune(RusLower, r):
			result.WriteRune(shiftRune(r, RusLower, shift))
		case strings.ContainsRune(RusUpper, r):
			result.WriteRune(shiftRune(r, RusUpper, shift))
		default:
			result.WriteRune(r)
		}
	}

	return result.String()
}

func shiftRune(r rune, alphabet string, shift int) rune {
	runes := []rune(alphabet)
	length := len(runes)

	var index int
	for i, v := range runes {
		if v == r {
			index = i
			break
		}
	}

	newIndex := (index + shift) % length
	if newIndex < 0 {
		newIndex += length
	}

	return runes[newIndex]
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
