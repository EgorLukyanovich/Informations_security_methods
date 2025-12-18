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

var tpl *template.Template

func init() {

	var err error

	tpl, err = template.ParseFiles("./internal/templates/ui.html")
	if err != nil {
		panic(err)
	}
}

var rsaCipher = &lab.RSACipher{}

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
			cipher, err := lab.EncryptRSA(text, rsaCipher)
			if err != nil {
				data.Result = err.Error()
				break
			}

			data.Result =
				rsaCipher.KeysInfo() +
					"\n=== ШИФРОТЕКСТ ===\n" +
					cipher

		case "dec":
			plain, err := lab.DecryptRSA(text, rsaCipher)
			if err != nil {
				data.Result = err.Error()
			} else {
				data.Result = plain
			}
		}

	case "rc5hash":
		if action == "enc" {
			res, err := lab.HashRC5(text)
			if err != nil {
				data.Result = err.Error()
			} else {
				data.Result = res
			}
		}

	}

	tpl.Execute(w, data)
}

func main() {
	http.HandleFunc("/", handler)
	http.ListenAndServe(":8080", nil)
}
