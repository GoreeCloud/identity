// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"image/jpeg"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// A person's own photo. It lies in a folder beside the accounts, under the permanent
// ID that Identity gave the person, so a new name or username never loses it. Only
// the person gets it from here. Without a folder there are no photos.

const (
	photoSide = 512       // The page and the app cut every photo to this size.
	maxPhoto  = 512 << 10 // Far more than such a photo needs.
)

var (
	permanentID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	errPhoto    = refusal{http.StatusUnprocessableEntity, "photo"}
)

type photos struct {
	folder string
	one    sync.Mutex // One picture at a time is enough, and keeps the memory small.
}

// jpegPhoto is an answer that is a picture.
type jpegPhoto []byte

func (p *photos) at(id string) (string, error) {
	if p.folder == "" || !permanentID.MatchString(id) {
		return "", errGone
	}
	return filepath.Join(p.folder, id+".jpg"), nil
}

// added says when the photo was placed, in milliseconds, or 0.
func (p *photos) added(id string) int64 {
	at, err := p.at(id)
	if err != nil {
		return 0
	}
	about, err := os.Stat(at)
	if err != nil {
		return 0
	}
	return about.ModTime().UnixMilli()
}

func (p *photos) read(id string) (jpegPhoto, error) {
	at, err := p.at(id)
	if err != nil {
		return nil, err
	}
	picture, err := os.ReadFile(at)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errGone
	}
	return picture, err
}

// clean draws the picture anew. Where it was taken, the camera, a hidden smaller
// picture and anything that was only made to look like a photo stay behind.
func clean(given []byte) ([]byte, error) {
	size, err := jpeg.DecodeConfig(bytes.NewReader(given))
	if err != nil || size.Width != photoSide || size.Height != photoSide {
		return nil, errPhoto
	}
	picture, err := jpeg.Decode(bytes.NewReader(given))
	if err != nil {
		return nil, errPhoto
	}
	var drawn bytes.Buffer
	if err := jpeg.Encode(&drawn, picture, &jpeg.Options{Quality: 88}); err != nil {
		return nil, err
	}
	return drawn.Bytes(), nil
}

func (p *photos) keep(id string, from io.Reader) error {
	at, err := p.at(id)
	if err != nil {
		return err
	}
	given, err := io.ReadAll(io.LimitReader(from, maxPhoto+1))
	if err != nil || len(given) > maxPhoto {
		return errPhoto
	}
	p.one.Lock()
	defer p.one.Unlock()
	drawn, err := clean(given)
	if err != nil {
		return err
	}
	// Whole or not at all, also when the power fails.
	fresh, err := os.CreateTemp(p.folder, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(fresh.Name())
	_, err = fresh.Write(drawn)
	if err = errors.Join(err, fresh.Sync(), fresh.Close()); err != nil {
		return err
	}
	return os.Rename(fresh.Name(), at)
}

func (p *photos) remove(id string) error {
	at, err := p.at(id)
	if err != nil {
		return err
	}
	if err := os.Remove(at); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
