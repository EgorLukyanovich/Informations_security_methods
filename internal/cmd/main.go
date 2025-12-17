package main

import (
	"html/template"
	"net/http"
	"strconv"

	"github.com/egor_lukyanovich/information_security_methods/internal/lab"
)

type PageData struct {
	Result string
	Cipher string
}

var tpl = template.Must(template.New("ui").Parse(`
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>Шифрование</title>
</head>
<body>
<div>
<h2>Методы шифрования</h2>
<form method="POST">
<select name="cipher">
<option value="caesar" {{if eq .Cipher "caesar"}}selected{{end}}>Цезарь</option>
<option value="vigenere" {{if eq .Cipher "vigenere"}}selected{{end}}>Виженер</option>
<option value="rc5" {{if eq .Cipher "rc5"}}selected{{end}}>RC5 блочный</option>
<option value="rc5stream" {{if eq .Cipher "rc5stream"}}selected{{end}}>RC5 поточный</option>
<option value="rsa" {{if eq .Cipher "rsa"}}selected{{end}}>RSA</option>
<option value="rc5hash">RC5 Hash</option>

</select>

<textarea name="text" rows="4" placeholder="Текст"></textarea>

{{if eq .Cipher "caesar"}}
<input name="key" placeholder="Сдвиг">
{{else if eq .Cipher "vigenere"}}
<input name="key" placeholder="Ключ">
{{else if eq .Cipher "rc5"}}
<input name="key" placeholder="Ключ (16 байт)">
{{else if eq .Cipher "rc5stream"}}
<input name="key" placeholder="Ключ (16 байт)">
{{else if eq .Cipher "rsa"}}
{{else if eq .Cipher "rc5hash"}}
{{end}}


<button name="action" value="enc">Зашифровать</button>
<button name="action" value="dec">Расшифровать</button>

{{if eq .Cipher "caesar"}}
<button name="action" value="break">Взломать</button>
{{end}}
</form>

{{if .Result}}
<h3>Результат:</h3>
<pre>{{.Result}}</pre>
{{end}}
</div>
</body>
</html>`))

func handler(w http.ResponseWriter, r *http.Request) {
	data := PageData{Cipher: "caesar"}

	if c, err := r.Cookie("cipher"); err == nil {
		data.Cipher = c.Value
	}

	if r.Method == http.MethodGet {
		tpl.Execute(w, data)
		return
	}

	r.ParseForm()
	cipher := r.FormValue("cipher")
	text := r.FormValue("text")
	key := r.FormValue("key")
	action := r.FormValue("action")

	if cipher != "" {
		data.Cipher = cipher
		http.SetCookie(w, &http.Cookie{Name: "cipher", Value: cipher, Path: "/"})
	}

	rsaCipher := &lab.RSACipher{}

	switch data.Cipher {
	case "caesar":
		shift, _ := strconv.Atoi(key)
		switch action {
		case "enc":
			data.Result = lab.EncryptCaesar(text, shift)
		case "dec":
			data.Result = lab.DecryptCaesar(text, shift)
		case "break":
			for i, r := range lab.BreakCaesar(text) {
				data.Result += "Сдвиг " + strconv.Itoa(i+1) + ": " + r + "\n"
			}
		}
	case "vigenere":
		switch action {
		case "enc":
			data.Result = lab.EncryptVigenere(text, key)
		case "dec":
			data.Result = lab.DecryptVigenere(text, key)
		}

	case "rc5block":
		switch action {
		case "enc":
			res, err := lab.EncryptRC5(text, key)
			if err != nil {
				data.Result = err.Error()
			} else {
				data.Result = res
			}
		case "dec":
			res, err := lab.DecryptRC5(text, key)
			if err != nil {
				data.Result = err.Error()
			} else {
				data.Result = res
			}
		}
	case "rc5stream":
		switch action {
		case "enc":
			res, err := lab.EncryptRC5Stream(text, key)
			if err != nil {
				data.Result = err.Error()
			} else {
				data.Result = res
			}
		case "dec":
			res, err := lab.DecryptRC5Stream(text, key)
			if err != nil {
				data.Result = err.Error()
			} else {
				data.Result = res
			}
		}
	case "rsa":
		switch action {
		case "enc":
			data.Result, _ = lab.EncryptRSA(text)
		case "dec":
			data.Result, _ = lab.DecryptRSA(text, rsaCipher)
		}

		// case "rc5hash":
		// 	if action == "enc" {
		// 		res, err := lab.HashRC5(text)
		// 		if err != nil {
		// 			data.Result = err.Error()
		// 		} else {
		// 			data.Result = res
		// 		}
		// 	}

	}

	tpl.Execute(w, data)
}

func main() {
	http.HandleFunc("/", handler)
	http.ListenAndServe(":8080", nil)
}
