package lockswap

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// ImportPEM turns an existing RSA key in PEM form into a lockswap key file of
// type rsa-oaep-sha256. It accepts PKCS#8 and PKCS#1 private keys, PKIX
// ("PUBLIC KEY") and PKCS#1 ("RSA PUBLIC KEY") public keys, and a certificate.
// Encrypted PEM blocks are rejected: decrypt them with openssl first.
// The pass argument is unused and reserved.
func ImportPEM(data []byte, pass string) (*KeyFile, error) {
	_ = pass
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, errors.New("no PEM block found")
	}
	if x509.IsEncryptedPEMBlock(blk) || blk.Headers["Proc-Type"] != "" { //nolint:staticcheck
		return nil, errors.New("encrypted PEM is not supported, remove the passphrase with openssl first")
	}
	var priv *rsa.PrivateKey
	var pub *rsa.PublicKey
	switch blk.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		p, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("only RSA keys can be imported")
		}
		priv = p
	case "RSA PRIVATE KEY":
		p, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		priv = p
	case "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		p, ok := k.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("only RSA keys can be imported")
		}
		pub = p
	case "RSA PUBLIC KEY":
		p, err := x509.ParsePKCS1PublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		pub = p
	case "CERTIFICATE":
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		p, ok := c.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("only RSA keys can be imported")
		}
		pub = p
	default:
		return nil, errors.New("unsupported PEM type " + blk.Type)
	}
	k := &KeyFile{Type: TypeRSA}
	var err error
	if priv != nil {
		if priv.N.BitLen() < 2048 {
			return nil, errors.New("RSA below 2048 bits refused")
		}
		if k.Private, err = x509.MarshalPKCS8PrivateKey(priv); err != nil {
			return nil, err
		}
		pub = &priv.PublicKey
	} else if pub.N.BitLen() < 2048 {
		return nil, errors.New("RSA below 2048 bits refused")
	}
	if k.Public, err = x509.MarshalPKIXPublicKey(pub); err != nil {
		return nil, err
	}
	k.ID = keyID(TypeRSA, k.Public)
	return k, nil
}
