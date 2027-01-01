// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package custody

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/a2al/a2al"
)

const (
	BlobAlgAES256GCMChunkedV1 = "aes256gcm-chunked-v1"

	DefaultBlobChunkSize uint32 = 64 << 10 // 64 KiB plaintext per chunk
	MinBlobChunkSize     uint32 = 16 << 10 // 16 KiB minimum
	MaxBlobChunkSize     uint32 = 1 << 20  // 1 MiB maximum

	BlobTagSize       = 16
	BlobKeySize       = 32
	BlobBaseNonceSize = 8
	BlobNonceSize     = 12
	BlobIDSize        = 32
	BlobReadTokenSize = 32
	BlobAADSize       = 50 // 13 ("a2al-blob-v1\x00") + 32 (blob_id) + 4 (k) + 1 (is_final)

	MaxBlobSources          = 3
	MaxGroupBlobSources     = 1
	MaxInboundRefsPerObject = 4
)

var blobAADPrefix = [13]byte{'a', '2', 'a', 'l', '-', 'b', 'l', 'o', 'b', '-', 'v', '1', 0}

var (
	ErrBadBlobRef     = errors.New("custody: invalid encrypted cas ref")
	ErrBlobDecrypt    = errors.New("custody: blob chunk authentication failed")
	ErrSourceModified = errors.New("custody: local source file modified during upload")
)

// CalcBlobLayout computes the exact chunk count and ciphertext byte length for
// plainSize and chunkSize, rejecting out-of-range chunk sizes, uint32 nonce
// wraparound (numChunks > math.MaxUint32), and int64 size overflow.
func CalcBlobLayout(plainSize int64, chunkSize uint32) (numChunks uint64, encSize int64, err error) {
	if plainSize < 0 {
		return 0, 0, fmt.Errorf("%w: negative plain_size %d", ErrBadBlobRef, plainSize)
	}
	if chunkSize < MinBlobChunkSize || chunkSize > MaxBlobChunkSize {
		return 0, 0, fmt.Errorf("%w: chunk_size %d outside [%d, %d]", ErrBadBlobRef, chunkSize, MinBlobChunkSize, MaxBlobChunkSize)
	}
	if plainSize == 0 {
		return 1, BlobTagSize, nil
	}
	cs := uint64(chunkSize)
	ps := uint64(plainSize)
	numChunks = (ps-1)/cs + 1
	if numChunks == 0 || numChunks > math.MaxUint32 {
		return 0, 0, fmt.Errorf("%w: num_chunks %d exceeds uint32 bound", ErrBadBlobRef, numChunks)
	}
	tagBytes := numChunks * BlobTagSize
	if tagBytes > math.MaxInt64-ps {
		return 0, 0, fmt.Errorf("%w: enc_size overflow", ErrBadBlobRef)
	}
	encSize = int64(ps + tagBytes)
	return numChunks, encSize, nil
}

// BlobChunkEncOffset returns the exact ciphertext byte offset of chunk k.
func BlobChunkEncOffset(k uint32, chunkSize uint32) int64 {
	return int64(k) * (int64(chunkSize) + BlobTagSize)
}

// BlobChunkPlainSize returns the exact plaintext byte count of chunk k (0 <= k < numChunks).
func BlobChunkPlainSize(plainSize int64, chunkSize uint32, k uint32, numChunks uint64) int {
	if plainSize == 0 {
		return 0
	}
	if uint64(k)+1 < numChunks {
		return int(chunkSize)
	}
	return int(plainSize - int64(k)*int64(chunkSize))
}

// BlobChunkEncSize returns the exact ciphertext byte count (plain + 16B tag) of chunk k.
func BlobChunkEncSize(plainSize int64, chunkSize uint32, k uint32, numChunks uint64) int {
	return BlobChunkPlainSize(plainSize, chunkSize, k, numChunks) + BlobTagSize
}

// HashReadToken returns SHA-256(readToken), which is stored on the custodian
// instead of the plaintext read token.
func HashReadToken(readToken []byte) [32]byte {
	return sha256.Sum256(readToken)
}

// GenerateBlobSecrets generates fresh CSPRNG parameters for a new encrypted CAS blob.
func GenerateBlobSecrets() (blobID [BlobIDSize]byte, key [BlobKeySize]byte, baseNonce [BlobBaseNonceSize]byte, readToken [BlobReadTokenSize]byte, err error) {
	if _, err = rand.Read(blobID[:]); err != nil {
		return
	}
	if _, err = rand.Read(key[:]); err != nil {
		return
	}
	if _, err = rand.Read(baseNonce[:]); err != nil {
		return
	}
	if _, err = rand.Read(readToken[:]); err != nil {
		return
	}
	return
}

// ValidatedBlobSource holds decoded parameters for one BlobSource.
type ValidatedBlobSource struct {
	Raw          BlobSource
	IsA2AL       bool
	CustodianAID a2al.Address
	BoxOwner     a2al.Address
	BlobID       [BlobIDSize]byte
	ReadToken    []byte // 32B when IsA2AL
}

// ValidatedBlobRef holds validated cryptographic and carrier fields of an EncryptedCASRef.
type ValidatedBlobRef struct {
	Ref       EncryptedCASRef
	Key       [BlobKeySize]byte
	BaseNonce [BlobBaseNonceSize]byte
	NumChunks uint64
	Sources   []ValidatedBlobSource
}

// ValidateEncryptedCASRef strictly verifies version, algorithm, key/nonce sizes,
// chunk_size bounds, num_chunks <= MaxUint32, exact enc_size formula, optional
// ObjectID match, and per-source fields, allowing unknown URI schemes.
func ValidateEncryptedCASRef(ref EncryptedCASRef, expectedObjectID string) (ValidatedBlobRef, error) {
	if ref.Ver != 1 {
		return ValidatedBlobRef{}, fmt.Errorf("%w: unsupported ver %d", ErrBadBlobRef, ref.Ver)
	}
	if ref.Enc.Alg != BlobAlgAES256GCMChunkedV1 {
		return ValidatedBlobRef{}, fmt.Errorf("%w: unsupported alg %q", ErrBadBlobRef, ref.Enc.Alg)
	}
	if ref.ObjectID != "" {
		rawObj, err := hex.DecodeString(strings.TrimSpace(ref.ObjectID))
		if err != nil || len(rawObj) != 32 {
			return ValidatedBlobRef{}, fmt.Errorf("%w: bad object_id", ErrBadBlobRef)
		}
		if expectedObjectID != "" && !strings.EqualFold(strings.TrimSpace(ref.ObjectID), strings.TrimSpace(expectedObjectID)) {
			return ValidatedBlobRef{}, fmt.Errorf("%w: object_id mismatch", ErrBadBlobRef)
		}
	}
	numChunks, wantEncSize, err := CalcBlobLayout(ref.Enc.PlainSize, ref.Enc.ChunkSize)
	if err != nil {
		return ValidatedBlobRef{}, err
	}
	if ref.Enc.EncSize != wantEncSize {
		return ValidatedBlobRef{}, fmt.Errorf("%w: enc_size %d != expected %d", ErrBadBlobRef, ref.Enc.EncSize, wantEncSize)
	}
	keyBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ref.Enc.Key))
	if err != nil || len(keyBytes) != BlobKeySize {
		return ValidatedBlobRef{}, fmt.Errorf("%w: bad key", ErrBadBlobRef)
	}
	nonceBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(ref.Enc.Nonce))
	if err != nil || len(nonceBytes) != BlobBaseNonceSize {
		return ValidatedBlobRef{}, fmt.Errorf("%w: bad nonce", ErrBadBlobRef)
	}
	if len(ref.Sources) == 0 || len(ref.Sources) > MaxBlobSources {
		return ValidatedBlobRef{}, fmt.Errorf("%w: sources count %d out of bounds", ErrBadBlobRef, len(ref.Sources))
	}

	var out ValidatedBlobRef
	out.Ref = ref
	copy(out.Key[:], keyBytes)
	copy(out.BaseNonce[:], nonceBytes)
	out.NumChunks = numChunks
	out.Sources = make([]ValidatedBlobSource, 0, len(ref.Sources))

	for _, src := range ref.Sources {
		uri := strings.TrimSpace(src.URI)
		if uri == "" {
			return ValidatedBlobRef{}, fmt.Errorf("%w: empty source uri", ErrBadBlobRef)
		}
		bidBytes, err := hex.DecodeString(strings.TrimSpace(src.BlobID))
		if err != nil || len(bidBytes) != BlobIDSize {
			return ValidatedBlobRef{}, fmt.Errorf("%w: bad blob_id", ErrBadBlobRef)
		}
		vs := ValidatedBlobSource{Raw: src}
		copy(vs.BlobID[:], bidBytes)

		if strings.HasPrefix(uri, "a2al://") {
			custAID, ok := ParseCustodianAID(uri)
			if !ok {
				return ValidatedBlobRef{}, fmt.Errorf("%w: bad a2al custodian uri %q", ErrBadBlobRef, uri)
			}
			owner, err := a2al.ParseAddress(strings.TrimSpace(src.BoxOwner))
			if err != nil {
				return ValidatedBlobRef{}, fmt.Errorf("%w: bad box_owner", ErrBadBlobRef)
			}
			rtBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(src.ReadToken))
			if err != nil || len(rtBytes) != BlobReadTokenSize {
				return ValidatedBlobRef{}, fmt.Errorf("%w: bad read_token", ErrBadBlobRef)
			}
			vs.IsA2AL = true
			vs.CustodianAID = custAID
			vs.BoxOwner = owner
			vs.ReadToken = rtBytes
		}
		out.Sources = append(out.Sources, vs)
	}
	return out, nil
}

// BlobAEAD performs deterministic per-chunk AES-256-GCM encryption and decryption
// bound to (blob_id, chunk_index k, is_final).
type BlobAEAD struct {
	aead      cipher.AEAD
	baseNonce [BlobBaseNonceSize]byte
	blobID    [BlobIDSize]byte
	plainSize int64
	chunkSize uint32
	numChunks uint64
}

// NewBlobAEAD initializes a deterministic chunked AEAD codec.
func NewBlobAEAD(key []byte, baseNonce []byte, blobID [BlobIDSize]byte, plainSize int64, chunkSize uint32) (*BlobAEAD, error) {
	if len(key) != BlobKeySize {
		return nil, fmt.Errorf("%w: invalid key length %d", ErrBadBlobRef, len(key))
	}
	if len(baseNonce) != BlobBaseNonceSize {
		return nil, fmt.Errorf("%w: invalid base_nonce length %d", ErrBadBlobRef, len(baseNonce))
	}
	numChunks, _, err := CalcBlobLayout(plainSize, chunkSize)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	b := &BlobAEAD{
		aead:      aead,
		blobID:    blobID,
		plainSize: plainSize,
		chunkSize: chunkSize,
		numChunks: numChunks,
	}
	copy(b.baseNonce[:], baseNonce)
	return b, nil
}

func (b *BlobAEAD) nonceFor(k uint32) [BlobNonceSize]byte {
	var n [BlobNonceSize]byte
	copy(n[:8], b.baseNonce[:])
	binary.BigEndian.PutUint32(n[8:12], k)
	return n
}

func (b *BlobAEAD) aadFor(k uint32, isFinal bool) [BlobAADSize]byte {
	var aad [BlobAADSize]byte
	copy(aad[0:13], blobAADPrefix[:])
	copy(aad[13:45], b.blobID[:])
	binary.BigEndian.PutUint32(aad[45:49], k)
	if isFinal {
		aad[49] = 1
	}
	return aad
}

// NumChunks returns the exact total chunk count.
func (b *BlobAEAD) NumChunks() uint64 { return b.numChunks }

// EncryptChunk encrypts chunk k (0 <= k < numChunks) and appends ciphertext+tag to dst.
func (b *BlobAEAD) EncryptChunk(dst, plain []byte, k uint32) ([]byte, error) {
	if uint64(k) >= b.numChunks {
		return nil, fmt.Errorf("%w: chunk index %d >= %d", ErrBadBlobRef, k, b.numChunks)
	}
	wantPlain := BlobChunkPlainSize(b.plainSize, b.chunkSize, k, b.numChunks)
	if len(plain) != wantPlain {
		return nil, fmt.Errorf("%w: chunk %d plain len %d != %d", ErrBadBlobRef, k, len(plain), wantPlain)
	}
	isFinal := uint64(k)+1 == b.numChunks
	nonce := b.nonceFor(k)
	aad := b.aadFor(k, isFinal)
	return b.aead.Seal(dst, nonce[:], plain, aad[:]), nil
}

// DecryptChunk authenticates and decrypts chunk k (0 <= k < numChunks), appending plaintext to dst.
func (b *BlobAEAD) DecryptChunk(dst, ciphertext []byte, k uint32) ([]byte, error) {
	if uint64(k) >= b.numChunks {
		return nil, fmt.Errorf("%w: chunk index %d >= %d", ErrBlobDecrypt, k, b.numChunks)
	}
	wantEnc := BlobChunkEncSize(b.plainSize, b.chunkSize, k, b.numChunks)
	if len(ciphertext) != wantEnc {
		return nil, fmt.Errorf("%w: chunk %d ciphertext len %d != %d", ErrBlobDecrypt, k, len(ciphertext), wantEnc)
	}
	isFinal := uint64(k)+1 == b.numChunks
	nonce := b.nonceFor(k)
	aad := b.aadFor(k, isFinal)
	out, err := b.aead.Open(dst, nonce[:], ciphertext, aad[:])
	if err != nil {
		return nil, fmt.Errorf("%w: chunk %d: %v", ErrBlobDecrypt, k, err)
	}
	return out, nil
}

// StreamEncryptBlobFromOffset streams encrypted bytes from encStartOffset to encSize
// directly from plaintext src into dst with zero intermediate ciphertext file.
//
// Integrity guarantee: src is hashed sequentially from byte 0 through EOF, and
// SHA-256(src) == expectedObjectID (plus exact EOF without trailing bytes) is
// verified BEFORE writing the final chunk's ciphertext to dst. If the local source
// file was modified, truncated, or extended at any point, ErrSourceModified is
// returned before the final bytes leave the machine so the custodian never commits.
func StreamEncryptBlobFromOffset(
	src io.Reader,
	expectedObjectID [32]byte,
	codec *BlobAEAD,
	encStartOffset int64,
	dst io.Writer,
	onProgress func(writtenEnc int64) error,
) error {
	_, encSize, err := CalcBlobLayout(codec.plainSize, codec.chunkSize)
	if err != nil {
		return err
	}
	if encStartOffset < 0 || encStartOffset >= encSize {
		return fmt.Errorf("%w: start offset %d out of range [0, %d)", ErrBadBlobRef, encStartOffset, encSize)
	}

	chunkEncSpan := int64(codec.chunkSize) + BlobTagSize
	startChunk := uint32(encStartOffset / chunkEncSpan)
	startIntra := int(encStartOffset % chunkEncSpan)

	hasher := sha256.New()
	plainBuf := make([]byte, codec.chunkSize)
	ctBuf := make([]byte, 0, int(codec.chunkSize)+BlobTagSize)

	for k := uint64(0); k < codec.numChunks; k++ {
		wantPlain := BlobChunkPlainSize(codec.plainSize, codec.chunkSize, uint32(k), codec.numChunks)
		buf := plainBuf[:wantPlain]
		if wantPlain > 0 {
			if _, err := io.ReadFull(src, buf); err != nil {
				return fmt.Errorf("%w: short read at chunk %d: %v", ErrSourceModified, k, err)
			}
			_, _ = hasher.Write(buf)
		}

		isFinal := k+1 == codec.numChunks
		if isFinal {
			// Verify no trailing bytes were appended to src.
			var extra [1]byte
			n, rerr := src.Read(extra[:])
			if n > 0 || (rerr != nil && rerr != io.EOF) {
				return fmt.Errorf("%w: source file grew past expected size %d", ErrSourceModified, codec.plainSize)
			}
			var gotHash [32]byte
			copy(gotHash[:], hasher.Sum(nil))
			if gotHash != expectedObjectID {
				return fmt.Errorf("%w: plaintext sha256 mismatch", ErrSourceModified)
			}
		}

		if k < uint64(startChunk) {
			continue
		}

		ct, err := codec.EncryptChunk(ctBuf[:0], buf, uint32(k))
		if err != nil {
			return err
		}
		slice := ct
		if k == uint64(startChunk) && startIntra > 0 {
			if startIntra >= len(slice) {
				return fmt.Errorf("%w: intra-chunk offset %d >= %d", ErrBadBlobRef, startIntra, len(slice))
			}
			slice = slice[startIntra:]
		}
		n, werr := dst.Write(slice)
		if werr != nil {
			return werr
		}
		if n != len(slice) {
			return io.ErrShortWrite
		}
		if onProgress != nil {
			if err := onProgress(int64(n)); err != nil {
				return err
			}
		}
	}
	return nil
}

// StreamDecryptBlobFromChunk reads ciphertext chunks k = startChunk..numChunks-1
// from src, authenticates and decrypts each chunk in memory, and writes verified
// plaintext chunks sequentially to dst.
func StreamDecryptBlobFromChunk(
	src io.Reader,
	codec *BlobAEAD,
	startChunk uint32,
	dst io.Writer,
	onChunk func(plainDelta int64) error,
) error {
	if uint64(startChunk) >= codec.numChunks {
		return fmt.Errorf("%w: start chunk %d >= %d", ErrBadBlobRef, startChunk, codec.numChunks)
	}
	ctBuf := make([]byte, int(codec.chunkSize)+BlobTagSize)
	plainBuf := make([]byte, 0, int(codec.chunkSize))

	for k := uint64(startChunk); k < codec.numChunks; k++ {
		wantEnc := BlobChunkEncSize(codec.plainSize, codec.chunkSize, uint32(k), codec.numChunks)
		ct := ctBuf[:wantEnc]
		if _, err := io.ReadFull(src, ct); err != nil {
			return fmt.Errorf("custody: read ciphertext chunk %d: %w", k, err)
		}
		plain, err := codec.DecryptChunk(plainBuf[:0], ct, uint32(k))
		if err != nil {
			return err
		}
		if len(plain) > 0 {
			n, werr := dst.Write(plain)
			if werr != nil {
				return werr
			}
			if n != len(plain) {
				return io.ErrShortWrite
			}
			if onChunk != nil {
				if err := onChunk(int64(n)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
