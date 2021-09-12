package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"

	// "src-soft.com/hmorioka/debug"
	"src-soft.com/debug"
	// "./debug"
)

const MSG_LEN = 1500

type ellipticCurve int

const (
	P224 ellipticCurve = iota
	P256
	P384
	P521
)

func main() {
	plain := make([]byte, MSG_LEN)
	n, err := rand.Read(plain)
	if err != nil {
		panic(err)
	}
	if n != MSG_LEN {
		panic("plain length mismatch")
	}

	RSAtest(plain, 2048)
	RSAtest(plain, 4096)

	ECDSAtest(plain, P256)
	ECDSAtest(plain, P521)

	EDDSAtest(plain)
}

func RSAtest(plain []byte, keyLen int) {
	fmt.Printf("RSA %d\n", keyLen)
	priv, err := rsa.GenerateKey(rand.Reader, keyLen)
	if err != nil {
		panic(err)
	}

	hashed256 := sha256.Sum256(plain)
	sign, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, hashed256[:], nil)
	if err != nil {
		panic(err)
	}
	fmt.Printf("\tSHA256\t%d\n", len(sign))

	hashed512 := sha512.Sum512(plain)
	sign, err = rsa.SignPSS(rand.Reader, priv, crypto.SHA512, hashed512[:], nil)
	if err != nil {
		panic(err)
	}
	fmt.Printf("\tSHA512\t%d\n", len(sign))
}

func ECDSAtest(plain []byte, p ellipticCurve) {
	str := []string{"P224", "P256", "P382", "P521"}
	fmt.Printf("ECDSA %s\n", str[p])
	pFunc := [](func() elliptic.Curve){elliptic.P224, elliptic.P256, elliptic.P384, elliptic.P521}

	priv, err := ecdsa.GenerateKey(pFunc[p](), rand.Reader)
	if err != nil {
		panic(err)
	}

	fmt.Printf("SHA256\n")
	hashed256 := sha256.Sum256(plain)
	r, s, err := ecdsa.Sign(rand.Reader, priv, hashed256[:])
	if err != nil {
		panic(err)
	}
	rb := r.Bytes()
	debug.LHexDump("r", rb)
	sb := s.Bytes()
	debug.LHexDump("s", sb)
	asn1, err := ecdsa.SignASN1(rand.Reader, priv, hashed256[:])
	if err != nil {
		panic(err)
	}
	debug.LHexDump("ASN1", asn1)
	fmt.Printf("\tr %d\ts %d\tasn1 %d\n", len(rb), len(sb), len(asn1))

	fmt.Printf("SHA512\n")
	hashed512 := sha512.Sum512(plain)
	r, s, err = ecdsa.Sign(rand.Reader, priv, hashed512[:])
	if err != nil {
		panic(err)
	}
	rb = r.Bytes()
	debug.LHexDump("r", rb)
	sb = r.Bytes()
	debug.LHexDump("s", sb)
	asn1, err = ecdsa.SignASN1(rand.Reader, priv, hashed512[:])
	if err != nil {
		panic(err)
	}
	debug.LHexDump("ASN1", asn1)
	fmt.Printf("\tr %d\ts %d\tasn1 %d\n", len(rb), len(sb), len(asn1))
}

func EDDSAtest(plain []byte) {
	fmt.Printf("Ed25519\n")
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}

	hashed256 := sha256.Sum256(plain)
	s := ed25519.Sign(priv, hashed256[:])
	if err != nil {
		panic(err)
	}
	fmt.Printf("SHA256\t%d\n", len(s))

	hashed512 := sha512.Sum512(plain)
	s = ed25519.Sign(priv, hashed512[:])
	if err != nil {
		panic(err)
	}
	fmt.Printf("SHA512\t%d\n", len(s))
}
