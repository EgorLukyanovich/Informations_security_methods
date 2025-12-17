package lab

func EncryptVigenere(text, key string) string {
	if key == "" {
		return text
	}
	return vigenere(text, key, true)
}

func DecryptVigenere(text, key string) string {
	if key == "" {
		return text
	}
	return vigenere(text, key, false)
}

func vigenere(text, key string, encrypt bool) string {
	keyRunes := []rune(key)
	if len(keyRunes) == 0 {
		return text
	}
	ki := 0
	out := []rune{}

	for _, r := range text {
		alphabet := ""
		switch {
		case contains(EngLower, r):
			alphabet = EngLower
		case contains(EngUpper, r):
			alphabet = EngUpper
		case contains(RusLower, r):
			alphabet = RusLower
		case contains(RusUpper, r):
			alphabet = RusUpper
		default:
			out = append(out, r)
			continue
		}

		keyRune := keyRunes[ki%len(keyRunes)]
		shift := indexOf(alphabet, keyRune)
		if !encrypt {
			shift = -shift
		}

		out = append(out, shiftRune(r, alphabet, shift))
		ki++
	}
	return string(out)
}

func contains(alphabet string, r rune) bool {
	for _, v := range alphabet {
		if v == r {
			return true
		}
	}
	return false
}

func indexOf(alphabet string, r rune) int {
	for i, v := range alphabet {
		if v == r {
			return i
		}
	}
	return 0
}
