// Copyright 2026 The warren Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto"
	stdecdh "crypto/ecdh"
	"crypto/mlkem"
	"errors"
	"fmt"
	"io"
)

// Both components are FIPS approved, so unlike mlkem768x25519 these stay
// registered in FIPS 140 mode.
func init() {
	kexAlgoMap[KeyExchangeMLKEM768P256] = &mlkemNIST{curve: stdecdh.P256(), hash: crypto.SHA256, name: KeyExchangeMLKEM768P256}
	kexAlgoMap[KeyExchangeMLKEM1024P384] = &mlkemNIST{curve: stdecdh.P384(), hash: crypto.SHA384, k1024: true, name: KeyExchangeMLKEM1024P384}
}

// mlkemNIST implements the PQ/T hybrid key exchanges that combine ML-KEM
// with NIST-curve ECDH (RFC 10042, draft-ietf-sshm-mlkem-hybrid-kex):
//
//	mlkem768nistp256-sha256:  ML-KEM-768  + P-256 ECDH, SHA-256
//	mlkem1024nistp384-sha384: ML-KEM-1024 + P-384 ECDH, SHA-384
//
// Unlike mlkem768x25519-sha256, both components are FIPS 140-3 approved,
// so these are the post-quantum key exchanges usable in FIPS mode.
//
//	C_INIT  = C_PK2 || C_PK1   (ML-KEM encapsulation key || uncompressed point)
//	S_REPLY = S_CT2 || S_PK1   (ML-KEM ciphertext        || uncompressed point)
//	K       = HASH(K_PQ || K_CL), encoded as an SSH string
type mlkemNIST struct {
	curve stdecdh.Curve
	hash  crypto.Hash
	k1024 bool // ML-KEM-1024 instead of ML-KEM-768
	name  string
}

func (k *mlkemNIST) sizes() (ekSize, ctSize, pointSize int) {
	pointSize = 65 // P-256 uncompressed
	if k.curve == stdecdh.P384() {
		pointSize = 97
	}
	if k.k1024 {
		return mlkem.EncapsulationKeySize1024, mlkem.CiphertextSize1024, pointSize
	}
	return mlkem.EncapsulationKeySize768, mlkem.CiphertextSize768, pointSize
}

// decapsulator hides the ML-KEM-768 / ML-KEM-1024 type difference.
type decapsulator struct {
	ek  []byte
	dec func(ct []byte) ([]byte, error)
}

func (k *mlkemNIST) newDecapsulator(rand io.Reader) (*decapsulator, error) {
	seed := make([]byte, mlkem.SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, err
	}
	if k.k1024 {
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return nil, err
		}
		return &decapsulator{ek: dk.EncapsulationKey().Bytes(), dec: dk.Decapsulate}, nil
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, err
	}
	return &decapsulator{ek: dk.EncapsulationKey().Bytes(), dec: dk.Decapsulate}, nil
}

func (k *mlkemNIST) encapsulate(ek []byte) (secret, ct []byte, err error) {
	if k.k1024 {
		key, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			return nil, nil, err
		}
		secret, ct = key.Encapsulate()
		return secret, ct, nil
	}
	key, err := mlkem.NewEncapsulationKey768(ek)
	if err != nil {
		return nil, nil, err
	}
	secret, ct = key.Encapsulate()
	return secret, ct, nil
}

// sharedKey computes K as an SSH string.
func (k *mlkemNIST) sharedKey(pq, cl []byte) []byte {
	h := k.hash.New()
	h.Write(pq)
	h.Write(cl)
	secret := h.Sum(nil)
	K := make([]byte, stringLength(len(secret)))
	marshalString(K, secret)
	return K
}

func (k *mlkemNIST) Client(c packetConn, rand io.Reader, magics *handshakeMagics) (*kexResult, error) {
	ekSize, ctSize, pointSize := k.sizes()

	ecPriv, err := k.curve.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	dk, err := k.newDecapsulator(rand)
	if err != nil {
		return nil, err
	}
	if len(dk.ek) != ekSize {
		return nil, errors.New("ssh: internal error: ML-KEM key size")
	}

	clientInit := append(dk.ek, ecPriv.PublicKey().Bytes()...)
	if err := c.writePacket(Marshal(&kexECDHInitMsg{clientInit})); err != nil {
		return nil, err
	}

	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	var reply kexECDHReplyMsg
	if err := Unmarshal(packet, &reply); err != nil {
		return nil, err
	}
	if len(reply.EphemeralPubKey) != ctSize+pointSize {
		return nil, fmt.Errorf("ssh: peer's %s reply has wrong length", k.name)
	}

	pqSecret, err := dk.dec(reply.EphemeralPubKey[:ctSize])
	if err != nil {
		return nil, err
	}
	serverPoint, err := k.curve.NewPublicKey(reply.EphemeralPubKey[ctSize:])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %s ECDH point is not valid: %w", k.name, err)
	}
	clSecret, err := ecPriv.ECDH(serverPoint)
	if err != nil {
		return nil, fmt.Errorf("ssh: %s ECDH: %w", k.name, err)
	}
	K := k.sharedKey(pqSecret, clSecret)

	h := k.hash.New()
	magics.write(h)
	writeString(h, reply.HostKey)
	writeString(h, clientInit)
	writeString(h, reply.EphemeralPubKey)
	h.Write(K)

	return &kexResult{
		H:         h.Sum(nil),
		K:         K,
		HostKey:   reply.HostKey,
		Signature: reply.Signature,
		Hash:      k.hash,
	}, nil
}

func (k *mlkemNIST) Server(c packetConn, rand io.Reader, magics *handshakeMagics, priv AlgorithmSigner, algo string) (*kexResult, error) {
	ekSize, _, pointSize := k.sizes()

	packet, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	var kexInit kexECDHInitMsg
	if err := Unmarshal(packet, &kexInit); err != nil {
		return nil, err
	}
	if len(kexInit.ClientPubKey) != ekSize+pointSize {
		return nil, fmt.Errorf("ssh: peer's %s init has wrong length", k.name)
	}

	pqSecret, ct, err := k.encapsulate(kexInit.ClientPubKey[:ekSize])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %s encapsulation key is not valid: %w", k.name, err)
	}
	clientPoint, err := k.curve.NewPublicKey(kexInit.ClientPubKey[ekSize:])
	if err != nil {
		return nil, fmt.Errorf("ssh: peer's %s ECDH point is not valid: %w", k.name, err)
	}
	ecPriv, err := k.curve.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	clSecret, err := ecPriv.ECDH(clientPoint)
	if err != nil {
		return nil, fmt.Errorf("ssh: %s ECDH: %w", k.name, err)
	}
	serverReply := append(ct, ecPriv.PublicKey().Bytes()...)
	K := k.sharedKey(pqSecret, clSecret)

	hostKeyBytes := priv.PublicKey().Marshal()
	h := k.hash.New()
	magics.write(h)
	writeString(h, hostKeyBytes)
	writeString(h, kexInit.ClientPubKey)
	writeString(h, serverReply)
	h.Write(K)
	H := h.Sum(nil)

	sig, err := signAndMarshal(priv, rand, H, algo)
	if err != nil {
		return nil, err
	}
	reply := kexECDHReplyMsg{EphemeralPubKey: serverReply, HostKey: hostKeyBytes, Signature: sig}
	if err := c.writePacket(Marshal(&reply)); err != nil {
		return nil, err
	}
	return &kexResult{H: H, K: K, HostKey: hostKeyBytes, Signature: sig, Hash: k.hash}, nil
}
