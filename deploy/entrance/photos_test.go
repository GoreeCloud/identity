// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const photoOwner = "1f06d9f4-65bf-4d02-be36-946d39101b58"

func drawnPhoto(t *testing.T, wide, high int) []byte {
	t.Helper()
	p := image.NewRGBA(image.Rect(0, 0, wide, high))
	for y := range high {
		for x := range wide {
			p.Set(x, y, color.RGBA{uint8(x), uint8(y), 90, 255})
		}
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, p, nil); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// withPlace puts a note in front, as a phone's camera does with the place.
func withPlace(photo []byte) []byte {
	note := "Exif\x00\x00 taken at a secret place"
	length := len(note) + 2
	return append(append([]byte{0xff, 0xd8, 0xff, 0xe1, byte(length >> 8), byte(length)}, note...), photo[2:]...)
}

func photoToken(claims map[string]any) string {
	body, _ := json.Marshal(claims)
	return "e30." + base64.RawURLEncoding.EncodeToString(body) + ".c2ln"
}

func photoDoor(t *testing.T) (*account, func(method, action, kind string, body []byte) *httptest.ResponseRecorder, *map[string]any, *int) {
	t.Helper()
	claims, status := &map[string]any{"azp": accountClient, "sub": photoOwner}, new(int)
	*status = http.StatusOK
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(*status)
		w.Write([]byte(`{}`))
	}))
	t.Cleanup(engine.Close)
	engineAt, err := url.Parse(engine.URL)
	if err != nil {
		t.Fatal(err)
	}
	a, err := newAccount("identity.example.org", "personal", "", "", engineAt)
	if err != nil {
		t.Fatal(err)
	}
	a.photos.folder = t.TempDir()
	return a, func(method, action, kind string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://identity.example.org/account/api/"+action, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+photoToken(*claims))
		if kind != "" {
			r.Header.Set("Content-Type", kind)
		}
		w := httptest.NewRecorder()
		a.serve(w, r, "198.51.100.7")
		return w
	}, claims, status
}

func TestPhoto(t *testing.T) {
	a, ask, claims, status := photoDoor(t)
	if w := ask("GET", "photo", "", nil); w.Code != http.StatusNotFound {
		t.Fatal("no photo yet", w.Code)
	}
	given := withPlace(drawnPhoto(t, photoSide, photoSide))
	if w := ask("POST", "photo", "image/jpeg", given); w.Code != http.StatusNoContent {
		t.Fatal("keep", w.Code, w.Body)
	}
	w := ask("GET", "photo", "", nil)
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/jpeg" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("read", w.Code, w.Header())
	}
	if bytes.Contains(w.Body.Bytes(), []byte("secret place")) || bytes.Contains(w.Body.Bytes(), []byte("Exif")) {
		t.Fatal("the place is still in the photo")
	}
	if size, err := jpeg.DecodeConfig(w.Body); err != nil || size.Width != photoSide {
		t.Fatal("not a photo", err)
	}
	if a.photos.added(photoOwner) == 0 {
		t.Fatal("nobody knows when it was placed")
	}
	about, _ := os.Stat(filepath.Join(a.photos.folder, photoOwner+".jpg"))
	if about == nil || about.Mode().Perm() != 0o600 {
		t.Fatal("others on this machine can read it", about)
	}

	// Somebody else has none, and cannot reach this one.
	(*claims)["sub"] = "2f06d9f4-65bf-4d02-be36-946d39101b58"
	if w := ask("GET", "photo", "", nil); w.Code != http.StatusNotFound {
		t.Fatal("another person sees it", w.Code)
	}
	if w := ask("POST", "remove-photo", "application/json", []byte(`{}`)); w.Code != http.StatusNoContent || a.photos.added(photoOwner) == 0 {
		t.Fatal("another person removed it", w.Code)
	}
	for _, id := range []string{"", "../" + photoOwner, photoOwner + "/..", strings.ToUpper(photoOwner), "a"} {
		(*claims)["sub"] = id
		if w := ask("POST", "photo", "image/jpeg", given); w.Code != http.StatusNotFound {
			t.Fatal("a strange ID was believed", id, w.Code)
		}
	}
	(*claims)["sub"] = photoOwner

	// Identity decides whether a token counts, before anything is read or written.
	*status = http.StatusUnauthorized
	for _, c := range [][2]string{{"GET", ""}, {"POST", "image/jpeg"}} {
		if w := ask(c[0], "photo", c[1], given); w.Code != http.StatusUnauthorized {
			t.Fatal("a refused token", c, w.Code)
		}
	}
	if w := ask("POST", "remove-photo", "application/json", []byte(`{}`)); w.Code != http.StatusUnauthorized || a.photos.added(photoOwner) == 0 {
		t.Fatal("a refused token removed it", w.Code)
	}
	*status = http.StatusOK
	(*claims)["azp"] = "another-app"
	if w := ask("GET", "photo", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatal("another app's token", w.Code)
	}
	(*claims)["azp"] = phoneClient
	if w := ask("GET", "photo", "", nil); w.Code != 200 {
		t.Fatal("the phone app", w.Code)
	}
	if w := ask("POST", "remove-photo", "application/json", []byte(`{}`)); w.Code != http.StatusNoContent || a.photos.added(photoOwner) != 0 {
		t.Fatal("remove", w.Code)
	}
}

func TestNotAPhoto(t *testing.T) {
	a, ask, _, _ := photoDoor(t)
	good := drawnPhoto(t, photoSide, photoSide)
	if w := ask("POST", "photo", "image/jpeg", good); w.Code != http.StatusNoContent {
		t.Fatal(w.Code)
	}
	before, _ := os.ReadFile(filepath.Join(a.photos.folder, photoOwner+".jpg"))
	var drawn bytes.Buffer
	png.Encode(&drawn, image.NewRGBA(image.Rect(0, 0, photoSide, photoSide)))
	for name, c := range map[string]struct {
		body []byte
		kind string
		want int
	}{
		"a page":           {[]byte("<html><script>alert(1)</script>"), "image/jpeg", 422},
		"a PNG":            {drawn.Bytes(), "image/jpeg", 422},
		"nothing":          {nil, "image/jpeg", 422},
		"half a photo":     {good[:len(good)/3], "image/jpeg", 422},
		"not square":       {drawnPhoto(t, photoSide, 300), "image/jpeg", 422},
		"far too wide":     {drawnPhoto(t, 2000, 2000), "image/jpeg", 422},
		"far too large":    {append(bytes.Clone(good), make([]byte, maxPhoto)...), "image/jpeg", 422},
		"another type":     {good, "image/svg+xml", 400},
		"as a form":        {good, "multipart/form-data; boundary=x", 400},
		"without any type": {good, "", 400},
	} {
		if w := ask("POST", "photo", c.kind, c.body); w.Code != c.want {
			t.Error(name, w.Code, w.Body)
		}
	}
	after, _ := os.ReadFile(filepath.Join(a.photos.folder, photoOwner+".jpg"))
	if !bytes.Equal(before, after) {
		t.Error("a refused photo changed the old one")
	}
	if left, _ := os.ReadDir(a.photos.folder); len(left) != 1 {
		t.Error("something was left behind", left)
	}
	a.photos.folder = ""
	if w := ask("POST", "photo", "image/jpeg", good); w.Code != http.StatusNotFound {
		t.Error("without a folder", w.Code)
	}
	var none map[string]any
	if json.Unmarshal(ask("GET", "photo", "", nil).Body.Bytes(), &none); none["error"] != "not-found" {
		t.Error(none)
	}
}
