//go:build !windows && !linux

package stealer

import "errors"

func decodeOSCryptKey(encryptedKeyB64 string) ([]byte, error) {
	return nil, errors.New("browser credential decryption not implemented on this OS")
}

func decryptChromeBlob(blob, key []byte) ([]byte, error) {
	return nil, errors.New("browser credential decryption not implemented on this OS")
}
