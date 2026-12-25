// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 Ginkgo Backup

package compress

import (
	"errors"
	"fmt"
	"runtime"
	"sync"

	"github.com/klauspost/compress/zstd"
)

type CompressorType string

const (
	CompressNone    CompressorType = "none"
	CompressZstd    CompressorType = "zstd"
	CompressS2      CompressorType = "s2"
	CompressDeflate CompressorType = "deflate"
)

// MaxDecompressedSize caps the output of every chunk Decompress call.
// CDC chunks are bounded by cdcMaxSize (16 MiB), but small files (< 50 MiB
// streaming threshold) may be stored as a single blob without chunking, so
// we need a larger cap. 128 MiB safely handles legitimate files while still
// blocking extreme compression bombs. Manifests use MaxManifestDecompressedSize.
const MaxDecompressedSize = 128 * 1024 * 1024

// MaxManifestDecompressedSize caps the output of manifest (and manifest-like
// metadata such as alive indexes and source registries) decompression.
// Manifests are written by the application itself — checksum-verified and
// optionally encrypted — so the compression-bomb threat that justifies the
// tight chunk cap does not apply here. A source with millions of files
// produces a manifest well beyond 4 MiB (e.g. ~200k files ≈ 60 MiB), so we
// allow up to 256 MiB: comfortably above any realistic single-source
// manifest while still bounding peak memory.
const MaxManifestDecompressedSize = 256 * 1024 * 1024

// ErrDecompressedTooLarge is returned when a chunk Decompress call would
// produce more than MaxDecompressedSize bytes.
var ErrDecompressedTooLarge = fmt.Errorf("decompressed output exceeds %d bytes", MaxDecompressedSize)

// ErrManifestDecompressedTooLarge is returned when a manifest decompress
// call would produce more than MaxManifestDecompressedSize bytes. The
// distinct sentinel and message make manifest-size problems easy to
// distinguish from chunk compression-bomb defense.
var ErrManifestDecompressedTooLarge = fmt.Errorf("manifest exceeds decompression limit %d bytes", MaxManifestDecompressedSize)

// Compressor is the compression abstraction used for blob chunks and
// manifests.
//
// Alias contract: implementations may return the input slice itself when
// no transformation is needed (NoneCompressor does exactly this). Callers
// must treat returned slices as read-only and must not modify them — doing
// so would also corrupt the caller's own input buffer. Callers that need
// to mutate the output must copy it first.
type Compressor interface {
	Type() CompressorType
	Compress(data []byte) ([]byte, error)
	Decompress(data []byte) ([]byte, error)
	IsCompressed(data []byte) bool
}

type ZstdCompressor struct {
	level       int
	maxOutput   int64
	tooLargeErr error
	encs        chan *zstd.Encoder
	decs        chan *zstd.Decoder
	closeOnce   sync.Once
	closeErr    error
}

// Close releases the pooled encoders and decoders. Each instance owns up to
// 2*zstdPoolSize objects that keep large buffers (and encoder/decoder state)
// alive until explicitly closed, so every pipeline must close the compressor
// it created. Safe to call more than once; must not race with Compress/Decompress.
func (c *ZstdCompressor) Close() error {
	c.closeOnce.Do(func() {
		if c.encs != nil {
			close(c.encs)
			for enc := range c.encs {
				if err := enc.Close(); err != nil && c.closeErr == nil {
					c.closeErr = fmt.Errorf("close zstd encoder: %w", err)
				}
			}
			c.encs = nil
		}
		if c.decs != nil {
			close(c.decs)
			for dec := range c.decs {
				dec.Close()
			}
			c.decs = nil
		}
	})
	return c.closeErr
}

// zstdPoolSize 是每个 ZstdCompressor 池内预建编码器/解码器的个数。
// 池大小直接决定常驻内存：每个编码器都会懒分配一块历史缓冲（基础量级
// ~8 MiB，见 pooledEncoderMaxInput），池子过大就是纯浪费。
func zstdPoolSize() int {
	n := runtime.NumCPU()
	if n < 2 {
		n = 2
	}
	if n > 4 {
		n = 4
	}
	return n
}

// newZstdEncoder 创建一个池用的 zstd 编码器。关键选项：
//   - WithEncoderConcurrency(1)：zstd.Encoder 默认按 GOMAXPROCS 建内层编码器
//     通道，而每次 EncodeAll 只取其中一个；在 ZstdCompressor 已做池化的前提
//     下，默认值只会让每个池内编码器暗藏 GOMAXPROCS 份历史缓冲（16 核 × 8 池
//     × 16 MiB ≈ 2 GiB 量级），必须压到 1。
//   - WithLowerEncoderMem(true)：历史缓冲从 2×window 降到 window+块大小。
func newZstdEncoder(level int) (*zstd.Encoder, error) {
	return zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(level)),
		zstd.WithEncoderCRC(true),
		zstd.WithEncoderConcurrency(1),
		zstd.WithLowerEncoderMem(true),
	)
}

// newZstdDecoder 创建一个池用的 zstd 解码器。WithDecoderConcurrency(1) 同理：
// 默认值最多 4 份内层 blockDec 各自持有窗口缓冲，而 DecodeAll 每次只用一份。
func newZstdDecoder(maxOutput int64) (*zstd.Decoder, error) {
	return zstd.NewReader(nil,
		zstd.WithDecoderMaxMemory(uint64(maxOutput)),
		zstd.WithDecoderConcurrency(1),
	)
}

// pooledEncoderMaxInput 是交给池内编码器压缩的最大输入字节数。
// klauspost/zstd 的 EncodeAll 对单段输入会按整段输入长度扩张历史缓冲
// （fastBase.ensureHist(len(src))），而且永不收缩：只要池里某个编码器压过
// 一次 40 MiB 的 manifest，它就会永久占住 40 MiB。超过该阈值的载荷改走
// 一次性编码器、用完即 Close，池内编码器的缓冲永远停留在基础量级。
const pooledEncoderMaxInput = 8 << 20

func NewZstdCompressor(level int) *ZstdCompressor {
	return NewZstdCompressorWithLimit(level, MaxDecompressedSize, ErrDecompressedTooLarge)
}

// NewZstdCompressorWithLimit creates a zstd compressor whose Decompress
// allows up to maxOutput bytes of decompressed data and returns tooLargeErr
// when that limit is exceeded. Use this for application-written payloads
// (manifests, alive indexes, source registries) that legitimately exceed
// the chunk cap — pass MaxManifestDecompressedSize and
// ErrManifestDecompressedTooLarge. For chunk/blob decompression, prefer
// NewZstdCompressor which uses the compression-bomb-defense default.
func NewZstdCompressorWithLimit(level int, maxOutput int64, tooLargeErr error) *ZstdCompressor {
	if level < 1 || level > 22 {
		level = 1
	}
	if maxOutput <= 0 {
		maxOutput = MaxDecompressedSize
	}
	if tooLargeErr == nil {
		tooLargeErr = ErrDecompressedTooLarge
	}
	n := zstdPoolSize()
	encs := make(chan *zstd.Encoder, n)
	decs := make(chan *zstd.Decoder, n)
	for i := 0; i < n; i++ {
		enc, err := newZstdEncoder(level)
		if err != nil {
			panic(fmt.Sprintf("compress: create zstd encoder: %v", err))
		}
		// WithDecoderMaxMemory caps the memory a crafted zstd stream is
		// allowed to allocate during decoding, blocking compression bombs.
		// For manifest compressors the cap is raised to maxOutput so large
		// sources (hundreds of thousands of files) can still be loaded.
		dec, err := newZstdDecoder(maxOutput)
		if err != nil {
			panic(fmt.Sprintf("compress: create zstd decoder: %v", err))
		}
		encs <- enc
		decs <- dec
	}
	return &ZstdCompressor{level: level, maxOutput: maxOutput, tooLargeErr: tooLargeErr, encs: encs, decs: decs}
}

func (c *ZstdCompressor) Type() CompressorType { return CompressZstd }

func (c *ZstdCompressor) Compress(data []byte) ([]byte, error) {
	outCap := len(data)
	if outCap > 65536 {
		outCap = len(data) / 2
	}
	// 大载荷不进池：池内编码器的历史缓冲一旦被撑大就永不释放。
	if len(data) > pooledEncoderMaxInput {
		enc, err := newZstdEncoder(c.level)
		if err != nil {
			return nil, fmt.Errorf("compress: create zstd encoder: %w", err)
		}
		defer func() { _ = enc.Close() }()
		return enc.EncodeAll(data, make([]byte, 0, outCap)), nil
	}
	enc := <-c.encs
	defer func() { c.encs <- enc }()
	compressed := enc.EncodeAll(data, make([]byte, 0, outCap))
	return compressed, nil
}

func (c *ZstdCompressor) Decompress(data []byte) ([]byte, error) {
	dec := <-c.decs
	defer func() { c.decs <- dec }()
	decompressed, err := dec.DecodeAll(data, nil)
	if err != nil {
		// Only resource-limit failures map to the too-large sentinel:
		// ErrDecoderSizeExceeded is the WithDecoderMaxMemory cap, and
		// ErrWindowSizeExceeded is the derived max-window cap (the window
		// memory a stream would force us to allocate). Everything else is
		// an ordinary decode failure (corruption, truncated input, bad
		// magic) and must surface as-is — previously any failure with
		// non-empty input was misreported as a compression bomb.
		if errors.Is(err, zstd.ErrDecoderSizeExceeded) || errors.Is(err, zstd.ErrWindowSizeExceeded) {
			return nil, c.tooLargeErr
		}
		return nil, err
	}
	return decompressed, nil
}

var zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}

func (c *ZstdCompressor) IsCompressed(data []byte) bool {
	return len(data) >= 4 && string(data[:4]) == string(zstdMagic)
}

func DefaultCompressor() *ZstdCompressor {
	return NewZstdCompressor(1)
}

// NewCompressor returns a Compressor for the given type. For backward
// compatibility, an unknown type falls back to zstd at the requested level
// instead of failing. Use NewCompressorStrict when a mistyped configuration
// must surface as an error rather than silently changing the format.
func NewCompressor(ct CompressorType, level int) Compressor {
	switch ct {
	case CompressNone:
		return &NoneCompressor{}
	case CompressS2:
		return NewS2Compressor(level)
	case CompressDeflate:
		return NewDeflateCompressor(level)
	case CompressZstd:
		return NewZstdCompressor(level)
	default:
		return NewZstdCompressor(level)
	}
}

// NewCompressorStrict is like NewCompressor but returns an error for
// unknown compressor types instead of silently falling back to zstd.
// Prefer this when validating user-supplied configuration.
func NewCompressorStrict(ct CompressorType, level int) (Compressor, error) {
	switch ct {
	case CompressNone:
		return &NoneCompressor{}, nil
	case CompressS2:
		return NewS2Compressor(level), nil
	case CompressDeflate:
		return NewDeflateCompressor(level), nil
	case CompressZstd:
		return NewZstdCompressor(level), nil
	default:
		return nil, fmt.Errorf("unknown compressor type: %q", string(ct))
	}
}
