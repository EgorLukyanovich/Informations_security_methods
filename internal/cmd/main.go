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
</select>

<textarea name="text" rows="4" placeholder="Текст"></textarea>

{{if eq .Cipher "caesar"}}
<input name="key" placeholder="Сдвиг">
{{else}}
<input name="key" placeholder="Ключ">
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
	}

	tpl.Execute(w, data)
}

func main() {
	http.HandleFunc("/", handler)
	http.ListenAndServe(":8080", nil)
}
