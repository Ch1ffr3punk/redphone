package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"image/color"
	"net/url"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/awnumar/memguard"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

const paddingChar = '#'
const aeadOverhead = 16

// Mode markers (encrypted along with the payload, invisible in ciphertext)
const (
	modeMarkerNoAEAD byte = 0xA0
	modeMarkerAEAD   byte = 0xA1
)

// NATO encoding dictionary for voice transmission.
var NATO = func() []string {
	names := []string{
		"Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven",
		"Eight", "Nine", "Alfa", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot",
	}
	out := make([]string, 256)
	for i := 0; i < 256; i++ {
		out[i] = names[i>>4] + "-" + names[i&0x0F]
	}
	return out
}()

// HEX encoding dictionary for SMS transmission
var HEX = []string{
	"00  ", "01  ", "02  ", "03  ", "04  ", "05  ", "06  ", "07  ", "08  ", "09  ", "0A  ", "0B  ", "0C  ", "0D  ", "0E  ", "0F  ",
	"10  ", "11  ", "12  ", "13  ", "14  ", "15  ", "16  ", "17  ", "18  ", "19  ", "1A  ", "1B  ", "1C  ", "1D  ", "1E  ", "1F  ",
	"20  ", "21  ", "22  ", "23  ", "24  ", "25  ", "26  ", "27  ", "28  ", "29  ", "2A  ", "2B  ", "2C  ", "2D  ", "2E  ", "2F  ",
	"30  ", "31  ", "32  ", "33  ", "34  ", "35  ", "36  ", "37  ", "38  ", "39  ", "3A  ", "3B  ", "3C  ", "3D  ", "3E  ", "3F  ",
	"40  ", "41  ", "42  ", "43  ", "44  ", "45  ", "46  ", "47  ", "48  ", "49  ", "4A  ", "4B  ", "4C  ", "4D  ", "4E  ", "4F  ",
	"50  ", "51  ", "52  ", "53  ", "54  ", "55  ", "56  ", "57  ", "58  ", "59  ", "5A  ", "5B  ", "5C  ", "5D  ", "5E  ", "5F  ",
	"60  ", "61  ", "62  ", "63  ", "64  ", "65  ", "66  ", "67  ", "68  ", "69  ", "6A  ", "6B  ", "6C  ", "6D  ", "6E  ", "6F  ",
	"70  ", "71  ", "72  ", "73  ", "74  ", "75  ", "76  ", "77  ", "78  ", "79  ", "7A  ", "7B  ", "7C  ", "7D  ", "7E  ", "7F  ",
	"80  ", "81  ", "82  ", "83  ", "84  ", "85  ", "86  ", "87  ", "88  ", "89  ", "8A  ", "8B  ", "8C  ", "8D  ", "8E  ", "8F  ",
	"90  ", "91  ", "92  ", "93  ", "94  ", "95  ", "96  ", "97  ", "98  ", "99  ", "9A  ", "9B  ", "9C  ", "9D  ", "9E  ", "9F  ",
	"A0  ", "A1  ", "A2  ", "A3  ", "A4  ", "A5  ", "A6  ", "A7  ", "A8  ", "A9  ", "AA  ", "AB  ", "AC  ", "AD  ", "AE  ", "AF  ",
	"B0  ", "B1  ", "B2  ", "B3  ", "B4  ", "B5  ", "B6  ", "B7  ", "B8  ", "B9  ", "BA  ", "BB  ", "BC  ", "BD  ", "BE  ", "BF  ",
	"C0  ", "C1  ", "C2  ", "C3  ", "C4  ", "C5  ", "C6  ", "C7  ", "C8  ", "C9  ", "CA  ", "CB  ", "CC  ", "CD  ", "CE  ", "CF  ",
	"D0  ", "D1  ", "D2  ", "D3  ", "D4  ", "D5  ", "D6  ", "D7  ", "D8  ", "D9  ", "DA  ", "DB  ", "DC  ", "DD  ", "DE  ", "DF  ",
	"E0  ", "E1  ", "E2  ", "E3  ", "E4  ", "E5  ", "E6  ", "E7  ", "E8  ", "E9  ", "EA  ", "EB  ", "EC  ", "ED  ", "EE  ", "EF  ",
	"F0  ", "F1  ", "F2  ", "F3  ", "F4  ", "F5  ", "F6  ", "F7  ", "F8  ", "F9  ", "FA  ", "FB  ", "FC  ", "FD  ", "FE  ", "FF  ",
}

func encode(input byte, secondChannel bool) rune {
	switch {
	case input <= 9 && secondChannel:
		return rune(input + 'A')
	case input <= 9:
		return rune(input + 'Q')
	case input >= 10 && input <= 15:
		return rune(input - 10 + 'K')
	default:
		panic("Invalid input")
	}
}

func decode(input rune, secondChannel bool) byte {
	switch {
	case input >= 'A' && input <= 'J' && secondChannel:
		return byte(input - 'A')
	case input >= 'Q' && input <= 'Z' && !secondChannel:
		return byte(input - 'Q')
	case input >= 'K' && input <= 'P':
		return byte(input-'K') + 10
	default:
		panic("Invalid input")
	}
}

// buildPayload: marker + plaintext + '#' padding so that total (+tag if AEAD) is a multiple of 5.
func buildPayload(plaintext []byte, useAEAD bool) []byte {
	overhead := 0
	if useAEAD {
		overhead = aeadOverhead
	}
	marker := modeMarkerNoAEAD
	if useAEAD {
		marker = modeMarkerAEAD
	}
	payload := make([]byte, 0, len(plaintext)+1+5)
	payload = append(payload, marker)
	payload = append(payload, plaintext...)
	for (len(payload)+overhead)%5 != 0 {
		payload = append(payload, byte(paddingChar))
	}
	return payload
}

// stripMarker: removes the 1-byte mode marker (padding is kept).
func stripMarker(payload []byte) ([]byte, byte, error) {
	if len(payload) < 1 {
		return nil, 0, fmt.Errorf("payload too short")
	}
	return payload[1:], payload[0], nil
}

func encodeBinary(input []byte) string {
	var result strings.Builder
	secondChannel := false
	charactersInGroup := 0
	var allChars []rune
	for _, b := range input {
		high := b >> 4
		low := b & 0x0F
		allChars = append(allChars, encode(high, secondChannel), encode(low, !secondChannel))
		secondChannel = !secondChannel
	}
	for i, char := range allChars {
		result.WriteRune(char)
		charactersInGroup++
		if charactersInGroup == 5 {
			if i < len(allChars)-1 {
				result.WriteRune(' ')
			}
			charactersInGroup = 0
			if (i+1)%50 == 0 {
				result.WriteString("\n")
			}
		}
	}
	return result.String() + "\n"
}

func decodeBinary(input string) []byte {
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, input)
	var result []byte
	secondChannel := false
	for i := 0; i < len(cleaned); i += 2 {
		if i+1 >= len(cleaned) {
			break
		}
		highChar, lowChar := rune(cleaned[i]), rune(cleaned[i+1])
		decodedHigh := decode(highChar, secondChannel)
		decodedLow := decode(lowChar, !secondChannel)
		result = append(result, decodedHigh<<4|decodedLow)
		secondChannel = !secondChannel
	}
	return result
}

// cleanNATOToken: strips everything that is not a letter or '-'.
func cleanNATOToken(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '-' {
			return r
		}
		return -1
	}, s)
}

// find: lookup with normalization so dictionary entries with stray
// whitespace or trailing dots (used for readability) still match.
func find(s string, dict []string) int {
	clean := cleanNATOToken(s)
	if clean == "" {
		return -1
	}
	for i, v := range dict {
		if v == clean {
			return i
		}
	}
	return -1
}

// Crypto primitives
func encryptNoAEAD(payload []byte, key, nonce []byte) ([]byte, error) {
	cipher, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(payload))
	cipher.XORKeyStream(out, payload)
	return out, nil
}

func decryptNoAEAD(ciphertext, key, nonce []byte) ([]byte, error) {
	cipher, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ciphertext))
	cipher.XORKeyStream(out, ciphertext)
	return out, nil
}

func encryptAEAD(payload, key, nonce []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, payload, nil), nil
}

func decryptAEAD(ciphertext, key, nonce []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, nil)
}

// decryptAutoDetect recovers the plaintext, including the mode marker.
func decryptAutoDetect(ciphertext, key, nonce []byte) ([]byte, bool, error) {
	if len(ciphertext) == 0 {
		return nil, false, fmt.Errorf("ciphertext is empty")
	}

	if plain, openErr := decryptAEAD(ciphertext, key, nonce); openErr == nil {
		if len(plain) == 0 {
			return nil, true, fmt.Errorf("decrypted AEAD payload is empty")
		}
		if plain[0] != modeMarkerAEAD {
			return nil, true, fmt.Errorf("invalid AEAD mode marker 0x%02X", plain[0])
		}
		return plain, true, nil
	}

	plain, decErr := decryptNoAEAD(ciphertext, key, nonce)
	if decErr != nil {
		return nil, false, decErr
	}
	if len(plain) == 0 {
		return nil, false, fmt.Errorf("decrypted payload is empty")
	}
	if plain[0] != modeMarkerNoAEAD {
		return nil, false, fmt.Errorf(
			"unknown mode marker 0x%02X (wrong key/nonce, or an AEAD message that failed authentication)",
			plain[0],
		)
	}
	return plain, false, nil
}

func encodeNATO(data []byte) string {
	var words []string
	for _, b := range data {
		words = append(words, NATO[b])
	}

	const fieldWidth = 17

	var result strings.Builder
	lineNumber := 1
	for i := 0; i < len(words); i += 5 {
		end := i + 5
		if end > len(words) {
			end = len(words)
		}
		if i > 0 {
			result.WriteString("\n")
		}
		result.WriteString(fmt.Sprintf("%d\t", lineNumber))

		for j, w := range words[i:end] {
			if j > 0 {
				result.WriteString(" ")
			}
			if j < end-i-1 {
				dots := fieldWidth - len(w)
				if dots < 1 {
					dots = 1
				}
				result.WriteString(w)
				result.WriteString(strings.Repeat(".", dots))
			} else {
				result.WriteString(w)
			}
		}
		lineNumber++
	}
	return result.String()
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func decodeNATO(text string) ([]byte, error) {
	if strings.TrimSpace(text) == "" {
		return nil, fmt.Errorf("input is empty")
	}
	lines := strings.Split(text, "\n")
	var tokens []string
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) > 1 {
			line = parts[1]
		}
		tokens = append(tokens, strings.Fields(line)...)
	}
	var result []byte
	for _, token := range tokens {
		if isAllDigits(token) {
			continue
		}
		if cleanNATOToken(token) == "" {
			continue
		}
		index := find(token, NATO)
		if index == -1 {
			return nil, fmt.Errorf("NATO word not found in dictionary: %q (bytes=%x)", token, []byte(token))
		}
		result = append(result, byte(index))
	}
	return result, nil
}

// --- NEU: HEX-basierte Voice-Eingabe ---

// isHexInput: prüft, ob der Text ausschließlich aus Hex-Ziffern und
// Trennzeichen (Leerzeichen, Newlines) besteht. Wird für die
// automatische Erkennung von HEX-Eingaben im Voice-Modus verwendet.
func isHexInput(s string) bool {
	hasHex := false
	for _, r := range s {
		switch {
		case r == ' ' || r == '\n' || r == '\r' || r == '\t':
			continue
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
			hasHex = true
		default:
			return false
		}
	}
	return hasHex
}

// decodeHex: parst einen HEX-String (mit beliebigen Whitespace-Trennern)
// zu Bytes. Gerade Anzahl Hex-Ziffern erforderlich.
func decodeHex(s string) ([]byte, error) {
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	clean := b.String()
	if len(clean)%2 != 0 {
		return nil, fmt.Errorf("HEX input has odd number of digits (%d)", len(clean))
	}
	out, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid HEX: %v", err)
	}
	return out, nil
}

// decodeVoiceInput: entscheidet automatisch, ob der eingegebene Text
// NATO-Wörter oder HEX-Codes enthält. So kann der mitschreibende
// Empfänger einfach die gehörten Bytes als HEX eintippen.
func decodeVoiceInput(text string) ([]byte, string, error) {
	if isHexInput(text) {
		bytes, err := decodeHex(text)
		if err != nil {
			return nil, "", err
		}
		return bytes, "HEX", nil
	}
	bytes, err := decodeNATO(text)
	if err != nil {
		return nil, "", err
	}
	return bytes, "NATO", nil
}

func secureClearClipboard() {
	a := fyne.CurrentApp()
	windows := a.Driver().AllWindows()
	if len(windows) > 0 {
		clipboard := windows[0].Clipboard()
		randomData := make([]byte, 1024)
		rand.Read(randomData)
		clipboard.SetContent(string(randomData))
		clipboard.SetContent("")
	}
}

// GUI: key/nonce dialog
func showKeyNonceDialog(title string, callback func(key []byte, nonce []byte), parent fyne.Window) {
	keyEntry := widget.NewEntry()
	keyEntry.SetPlaceHolder("32-byte hex key (64 characters)")
	nonceEntry := widget.NewEntry()
	nonceEntry.SetPlaceHolder("12-byte hex nonce (24 characters)")

	dialogContent := container.NewVBox(
		widget.NewLabel("Key (32 bytes hex):"),
		keyEntry,
		widget.NewLabel("Nonce (12 bytes hex):"),
		nonceEntry,
	)

	d := dialog.NewCustomConfirm(title, "OK", "Cancel", dialogContent, func(confirmed bool) {
		if confirmed {
			keyText := strings.TrimSpace(keyEntry.Text)
			nonceText := strings.TrimSpace(nonceEntry.Text)

			if keyText == "" || nonceText == "" {
				dialog.ShowError(fmt.Errorf("key and nonce cannot be empty"), parent)
				return
			}
			if len(keyText) != 64 {
				dialog.ShowError(fmt.Errorf("key must be exactly 64 hex characters (got %d)", len(keyText)), parent)
				return
			}
			if len(nonceText) != 24 {
				dialog.ShowError(fmt.Errorf("nonce must be exactly 24 hex characters (got %d)", len(nonceText)), parent)
				return
			}

			keyBytes, err := hex.DecodeString(keyText)
			if err != nil {
				dialog.ShowError(fmt.Errorf("invalid hex format for key: %v", err), parent)
				return
			}
			nonceBytes, err := hex.DecodeString(nonceText)
			if err != nil {
				dialog.ShowError(fmt.Errorf("invalid hex format for nonce: %v", err), parent)
				return
			}
			if len(keyBytes) != 32 {
				dialog.ShowError(fmt.Errorf("key must be exactly 32 bytes after hex decoding"), parent)
				return
			}
			if len(nonceBytes) != 12 {
				dialog.ShowError(fmt.Errorf("nonce must be exactly 12 bytes after hex decoding"), parent)
				return
			}

			securedKey := memguard.NewBufferFromBytes(keyBytes)
			defer securedKey.Destroy()
			securedNonce := memguard.NewBufferFromBytes(nonceBytes)
			defer securedNonce.Destroy()

			keyCopy := make([]byte, securedKey.Size())
			copy(keyCopy, securedKey.Bytes())
			nonceCopy := make([]byte, securedNonce.Size())
			copy(nonceCopy, securedNonce.Bytes())

			callback(keyCopy, nonceCopy)

			keyEntry.SetText("")
			nonceEntry.SetText("")
		}
	}, parent)

	d.Resize(fyne.NewSize(500, 200))
	d.Show()
}

// Red theme
type redTheme struct {
	base fyne.Theme
}

func (p *redTheme) Font(s fyne.TextStyle) fyne.Resource {
	return theme.DefaultTheme().Font(s)
}

func (p *redTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNamePrimary:
		return color.NRGBA{R: 220, G: 20, B: 60, A: 255}
	case theme.ColorNameForegroundOnPrimary:
		return color.White
	case theme.ColorNameHyperlink:
		return color.NRGBA{R: 220, G: 20, B: 60, A: 255}
	default:
		return p.base.Color(name, variant)
	}
}

func (p *redTheme) Icon(name fyne.ThemeIconName) fyne.Resource { return p.base.Icon(name) }
func (p *redTheme) Size(name fyne.ThemeSizeName) float32      { return p.base.Size(name) }

func main() {
	memguard.CatchInterrupt()
	defer memguard.Purge()

	a := app.New()
	w := a.NewWindow("Red Phone")

	isDarkTheme := true
	a.Settings().SetTheme(&redTheme{base: theme.DarkTheme()})

	isVoiceMode := false
	useAEAD := true

	// Theme toggle
	var themeToggle *widget.Button
	themeToggle = widget.NewButton("☀️", func() {
		if isDarkTheme {
			a.Settings().SetTheme(&redTheme{base: theme.LightTheme()})
			isDarkTheme = false
			themeToggle.SetText("🌙")
		} else {
			a.Settings().SetTheme(&redTheme{base: theme.DarkTheme()})
			isDarkTheme = true
			themeToggle.SetText("☀️")
		}
	})
	themeToggle.Importance = widget.LowImportance

	// Voice/SMS toggle
	var voiceToggle *widget.Button
	voiceToggle = widget.NewButton("SMS", func() {
		isVoiceMode = !isVoiceMode
		if isVoiceMode {
			voiceToggle.SetText("Voice")
		} else {
			voiceToggle.SetText("SMS")
		}
	})
	voiceToggle.Importance = widget.HighImportance

	aeadCheck := widget.NewCheck("AEAD (ChaCha20-Poly1305)", func(checked bool) {
		useAEAD = checked
	})
	aeadCheck.SetChecked(true)

	textArea := widget.NewMultiLineEntry()
	textArea.Wrapping = fyne.TextWrapBreak
	textArea.TextStyle.Monospace = true
	textArea.PlaceHolder = "Enter text..."
	textAreaScroll := container.NewScroll(textArea)
	textAreaScroll.SetMinSize(fyne.NewSize(780, 400))

	statusBar := widget.NewLabel("Ready")
	statusBar.TextStyle.Monospace = true
	statusBar.TextStyle.Italic = true

	modeLabel := widget.NewLabel("Mode: –")
	modeLabel.TextStyle.Monospace = true
	modeLabel.Importance = widget.MediumImportance

	infoBtn := widget.NewButtonWithIcon("", theme.InfoIcon(), func() {
		projURL, _ := url.Parse("https://github.com/Ch1ffr3punk/RedPhone")
		projectLink := widget.NewHyperlink("An Open Source project", projURL)
		okButton := widget.NewButton("OK", func() {
			if overlays := w.Canvas().Overlays(); overlays.Top() != nil {
				overlays.Remove(overlays.Top())
			}
		})
		okButton.Importance = widget.HighImportance
		content := container.NewVBox(
			widget.NewLabelWithStyle("Red Phone v0.1.2", fyne.TextAlignCenter, fyne.TextStyle{Bold: true}),
			widget.NewSeparator(),
			container.NewHBox(layout.NewSpacer(), projectLink, layout.NewSpacer()),
			widget.NewLabelWithStyle("released under the Apache 2.0 license", fyne.TextAlignCenter, fyne.TextStyle{}),
			widget.NewLabelWithStyle("© 2026 Ch1ffr3punk", fyne.TextAlignCenter, fyne.TextStyle{}),
			container.NewHBox(layout.NewSpacer(), okButton, layout.NewSpacer()),
		)
		dialog.ShowCustomWithoutButtons("", content, w)
	})
	infoBtn.Importance = widget.LowImportance

	// Encrypt
	encryptBtn := widget.NewButton("Encrypt", func() {
		if strings.TrimSpace(textArea.Text) == "" {
			statusBar.SetText("Error: Input field is empty")
			dialog.ShowError(fmt.Errorf("input field cannot be empty"), w)
			return
		}

		showKeyNonceDialog("Enter Key and Nonce", func(key []byte, nonce []byte) {
			plaintext := []byte(textArea.Text)
			payload := buildPayload(plaintext, useAEAD)

			var encrypted []byte
			var err error
			if useAEAD {
				encrypted, err = encryptAEAD(payload, key, nonce)
			} else {
				encrypted, err = encryptNoAEAD(payload, key, nonce)
			}

			if err != nil {
				statusBar.SetText("Encryption failed: " + err.Error())
				dialog.ShowError(fmt.Errorf("encryption failed: %v", err), w)
				return
			}

			var result string
			if isVoiceMode {
				result = encodeNATO(encrypted)
				statusBar.SetText("Encrypted to NATO format")
			} else {
				result = encodeBinary(encrypted)
				statusBar.SetText("Encrypted to SMS format")
			}

			textArea.SetText(result)
			setModeLabel(modeLabel, useAEAD, "selected")
		}, w)
	})
	encryptBtn.Importance = widget.HighImportance

	// Decrypt (auto-detect: HEX or NATO in voice mode)
	decryptBtn := widget.NewButton("Decrypt", func() {
		if strings.TrimSpace(textArea.Text) == "" {
			statusBar.SetText("Error: Input field is empty")
			dialog.ShowError(fmt.Errorf("input field cannot be empty"), w)
			return
		}

		showKeyNonceDialog("Enter Key and Nonce", func(key []byte, nonce []byte) {
			var decoded []byte
			var decodeErr error
			var inputFormat string

			if isVoiceMode {
				// NEU: erkennt automatisch HEX oder NATO
				decoded, inputFormat, decodeErr = decodeVoiceInput(textArea.Text)
			} else {
				decoded = decodeBinary(textArea.Text)
				inputFormat = "HEX"
			}
			if decodeErr != nil {
				statusBar.SetText("Decode failed: " + decodeErr.Error())
				dialog.ShowError(fmt.Errorf("decode failed: %v", decodeErr), w)
				return
			}

			plaintext, detectedAEAD, err := decryptAutoDetect(decoded, key, nonce)
			if err != nil {
				statusBar.SetText("Decryption failed: " + err.Error())
				dialog.ShowError(fmt.Errorf("decryption failed: %v", err), w)
				setModeLabelUnknown(modeLabel, "unknown")
				return
			}

			withoutMarker, _, mErr := stripMarker(plaintext)
			if mErr != nil {
				statusBar.SetText("Internal error: " + mErr.Error())
				dialog.ShowError(fmt.Errorf("internal error: %v", mErr), w)
				return
			}

			textArea.SetText(string(withoutMarker))
			statusBar.SetText(fmt.Sprintf("Decrypted successfully (input: %s)", inputFormat))
			setModeLabel(modeLabel, detectedAEAD, "detected")
		}, w)
	})
	decryptBtn.Importance = widget.HighImportance

	// Clear
	clearBtn := widget.NewButton("Clear", func() {
		textArea.SetText("")
		secureClearClipboard()
		statusBar.SetText("All data securely cleared from display and clipboard")
		modeLabel.SetText("Mode: –")
	})
	clearBtn.Importance = widget.HighImportance

	header := container.NewHBox(
		infoBtn,
		layout.NewSpacer(),
		aeadCheck,
		voiceToggle,
		themeToggle,
	)

	buttonContainer := container.NewHBox(
		encryptBtn,
		decryptBtn,
		clearBtn,
	)

	bottomPanel := container.NewVBox(
		container.NewCenter(buttonContainer),
		widget.NewSeparator(),
		container.NewHBox(
			modeLabel,
			widget.NewSeparator(),
			statusBar,
			layout.NewSpacer(),
		),
	)

	mainContent := container.NewBorder(
		header,
		bottomPanel,
		nil,
		nil,
		textAreaScroll,
	)

	w.SetContent(mainContent)
	w.Resize(fyne.NewSize(800, 600))
	w.CenterOnScreen()
	w.ShowAndRun()
}

func setModeLabel(lbl *widget.Label, aead bool, verb string) {
	if aead {
		lbl.SetText("Mode: AEAD (" + verb + ")")
	} else {
		lbl.SetText("Mode: no AEAD (" + verb + ")")
	}
}

func setModeLabelUnknown(lbl *widget.Label, desc string) {
	lbl.SetText("Mode: " + desc)
}
