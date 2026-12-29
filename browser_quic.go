package placebo

import (
	"math/rand/v2"
	"time"

	utls "github.com/refraction-networking/utls"

	quic "github.com/only-ports/placebo/internal/uquic"
)

// Everybody on the way can read the first packets of QUIC. These are the ones of Chrome 159,
// written down from its connections to a test server:
//
//   - two packets of 1250 bytes, with the numbers 1 and 2;
//   - the first one has the first few bytes of the ClientHello and its end, half of it in
//     all, and the second one the middle;
//   - both are cut into frames at random, with pings and padding between them.
const (
	quicPacket     = 1250
	trustAnchorsID = 0xca34 // an extension that uTLS does not know

	quicVersions   = 0x11   // transport parameters
	quicInitialRTT = 0x3127 // of Google
	quicOptions    = 0x3128
)

// quicSpec returns how Chrome opens a connection. rtt is what it remembers of an earlier one
// to this server, 0 if there was none.
func quicSpec(rtt time.Duration) (quic.QUICSpec, error) {
	captured, err := (&utls.Fingerprinter{AllowBluntMimicry: true}).RawClientHello(chrome159)
	if err != nil {
		return quic.QUICSpec{}, err
	}
	parameters := utls.TransportParameters{
		utls.MaxIdleTimeout(30000),
		utls.MaxUDPPayloadSize(1472),
		utls.InitialMaxData(15728640),
		utls.InitialMaxStreamDataBidiLocal(6291456),
		utls.InitialMaxStreamDataBidiRemote(6291456),
		utls.InitialMaxStreamDataUni(6291456),
		utls.InitialMaxStreamsBidi(100),
		utls.InitialMaxStreamsUni(103),
		utls.InitialSourceConnectionID([]byte{}),
		utls.MaxDatagramFrameSize(65536),
		&utls.FakeQUICTransportParameter{Id: quicVersions, Val: quicVersionList()},
		&utls.FakeQUICTransportParameter{Id: quicOptions, Val: []byte("ORIG")},
		quic.VariableLengthGREASEQTP(17),
	}
	if rtt > 0 {
		parameters = append(parameters, &utls.FakeQUICTransportParameter{Id: quicInitialRTT, Val: quicVarint(uint64(rtt.Microseconds()))})
	}
	extensions := []utls.TLSExtension{
		quic.ShuffleQUICTransportParameters(&utls.QUICTransportParametersExtension{TransportParameters: parameters}),
		&utls.SNIExtension{},
		&utls.ALPNExtension{AlpnProtocols: []string{"h3"}},
		&utls.ApplicationSettingsExtensionNew{SupportedProtocols: []string{"h3"}},
		&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519MLKEM768}, {Group: utls.X25519}}},
		&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519MLKEM768, utls.X25519, utls.CurveP256, utls.CurveP384}},
		&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13}},
		&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
		&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
			utls.ECDSAWithP256AndSHA256, utls.PSSWithSHA256, utls.PKCS1WithSHA256, utls.ECDSAWithP384AndSHA384, utls.PSSWithSHA384,
			utls.PKCS1WithSHA384, utls.PSSWithSHA512, utls.PKCS1WithSHA512, utls.PKCS1WithSHA1}},
		&utls.UtlsCompressCertExtension{Algorithms: []utls.CertCompressionAlgo{utls.CertCompressionBrotli}},
	}
	for _, e := range captured.Extensions { // those are the same in both protocols
		switch e := e.(type) {
		case *utls.GenericExtension:
			if e.Id == trustAnchorsID {
				extensions = append(extensions, e)
			}
		case *utls.GREASEEncryptedClientHelloExtension:
			if err := freshECH(e, true); err != nil {
				return quic.QUICSpec{}, err
			}
			extensions = append(extensions, e)
		}
	}
	return quic.QUICSpec{
		InitialPacketSpec: quic.InitialPacketSpec{
			DestConnIDLength:        8,
			InitPacketNumber:        1,
			InitPacketNumberLengths: []quic.PacketNumberLen{1, 2},
			FrameBuilder:            chromeFlight{},
			InitialPackets:          []quic.InitialPacketPlan{{PacketSize: quicPacket}, {PacketSize: quicPacket}},
		},
		ClientHelloSpec: &utls.ClientHelloSpec{
			TLSVersMin: utls.VersionTLS13, TLSVersMax: utls.VersionTLS13,
			CipherSuites:       []uint16{utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384, utls.TLS_CHACHA20_POLY1305_SHA256},
			CompressionMethods: []uint8{0},
			Extensions:         utls.ShuffleChromeTLSExtensions(extensions),
		},
	}, nil
}

// quicVersionList has the version in use, and those that would do: one that is made up, for
// which only numbers like 0x?a?a?a?a are allowed, and the same again.
func quicVersionList() []byte {
	b := []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	for i := range 4 {
		b[4+i] = byte(rand.IntN(16))<<4 | 0x0a
	}
	return b
}

// quicVarint writes a number the shortest way.
func quicVarint(n uint64) []byte {
	switch {
	case n < 1<<6:
		return []byte{byte(n)}
	case n < 1<<14:
		return []byte{byte(n>>8) | 0x40, byte(n)}
	}
	n = min(n, 1<<30-1)
	return []byte{byte(n>>24) | 0x80, byte(n >> 16), byte(n >> 8), byte(n)}
}

// chromeFlight divides a ClientHello between the first two packets.
type chromeFlight struct{}

func chromeFrames(length, least, most int) quic.QUICRandomFrames {
	return quic.QUICRandomFrames{MinPING: 2, MaxPING: 11, MinCRYPTO: uint8(least), MaxCRYPTO: uint8(most), MinPADDING: 1, MaxPADDING: 6, Length: uint16(length)}
}

func (chromeFlight) BuildFlight(hello []byte, budgets []quic.InitialDatagramBudget) ([][]byte, error) {
	head := 55 + rand.IntN(32)
	tail := len(hello)/2 - head
	room := func(i int) int { return budgets[min(i, len(budgets)-1)].MaxFrameBytes - i } // the second number takes a byte more
	f := quic.QUICRandomFlightFrames{PerDatagram: []quic.QUICRandomFlightDatagram{
		{CryptoRanges: []quic.QUICCryptoRange{{Offset: 0, Length: head}, {Offset: -tail}}, Frames: chromeFrames(room(0), 1, 5)},
		{CryptoRanges: []quic.QUICCryptoRange{{Offset: head, Length: -tail}}, Frames: chromeFrames(room(1), 5, 12)},
	}}
	return f.BuildFlight(hello, budgets)
}

// Build is for what is sent again after a loss.
func (chromeFlight) Build(part []byte) ([]byte, error) {
	f := chromeFrames(quicPacket-35, 1, 5)
	return f.Build(part)
}
