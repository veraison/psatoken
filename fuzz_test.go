// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package psatoken

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"testing"

	cbor "github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/veraison/eat"
	cose "github.com/veraison/go-cose"
)

// The fuzz targets in this file are structure-aware: the fuzzer's input is not
// parsed as a token, but consumed as a sequence of choices by tokenGen, which
// always emits well-formed CBOR (or JSON). This way the time is spent in
// psatoken, rather than in the error paths of the CBOR and JSON parsers.
//
// Malformed input is intentionally not covered: the CBOR library rejects it
// before calling into psatoken, and functions such as
// encoding.PopulateStructFromCBOR expect well-formed input.
//
// Run with, e.g.:
//
//	go test -run '^$' -fuzz '^FuzzClaimsCBOR$' -fuzztime 1m .

type claimKind int

const (
	kindProfile claimKind = iota
	kindClientID
	kindLifecycle
	kindImplID
	kindBootSeed
	kindCertRef
	kindSwComponents
	kindNoSwMeasurements
	kindNonce
	kindInstID
	kindText
	kindHash
)

type claimSpec struct {
	key  int    // CBOR key
	name string // JSON key
	kind claimKind
}

type profileSpec struct {
	name   string
	claims []claimSpec
}

func p2Spec(name string, bootSeedKey int) profileSpec {
	return profileSpec{name, []claimSpec{
		{265, "eat-profile", kindProfile},
		{2394, "psa-client-id", kindClientID},
		{2395, "psa-security-lifecycle", kindLifecycle},
		{2396, "psa-implementation-id", kindImplID},
		{bootSeedKey, "psa-boot-seed", kindBootSeed},
		{2398, "psa-certification-reference", kindCertRef},
		{2399, "psa-software-components", kindSwComponents},
		{10, "psa-nonce", kindNonce},
		{256, "psa-instance-id", kindInstID},
		{2400, "psa-verification-service-indicator", kindText},
	}}
}

var fuzzProfiles = []profileSpec{
	p2Spec(RFC9783ProfileName, 268),
	p2Spec(Profile2Name, 2397),
	{Profile1Name, []claimSpec{
		{-75000, "psa-profile", kindProfile},
		{-75001, "psa-client-id", kindClientID},
		{-75002, "psa-security-lifecycle", kindLifecycle},
		{-75003, "psa-implementation-id", kindImplID},
		{-75004, "psa-boot-seed", kindBootSeed},
		{-75005, "psa-hwver", kindCertRef},
		{-75006, "psa-software-components", kindSwComponents},
		{-75008, "psa-nonce", kindNonce},
		{-75009, "psa-instance-id", kindInstID},
		{-75010, "psa-verification-service-indicator", kindText},
		{-75007, "psa-no-software-measurements", kindNoSwMeasurements},
	}},
}

var swComponentSpec = []claimSpec{
	{2, "measurement-value", kindHash},
	{5, "signer-id", kindHash},
	{1, "measurement-type", kindText},
	{4, "version", kindText},
	{6, "measurement-description", kindText},
}

type member struct {
	key  any    // CBOR key, usually an int
	name string // JSON key
	val  []byte
}

// tokenGen turns fuzzer input into a well-formed encoded claims-set. Choice 0
// is always the valid one, and exhausted input reads as 0, so empty input
// produces a valid token, and each input byte is a potential deviation from it.
type tokenGen struct {
	data   []byte
	asJSON bool
}

func (g *tokenGen) next() byte {
	if len(g.data) == 0 {
		return 0
	}
	b := g.data[0]
	g.data = g.data[1:]
	return b
}

func (g *tokenGen) pick(n int) int { return int(g.next()) % n }

func (g *tokenGen) uint64() uint64 {
	var buf [8]byte
	g.data = g.data[copy(buf[:], g.data):]
	return binary.LittleEndian.Uint64(buf[:])
}

// scalar encodes a Go value. []byte becomes a bstr in CBOR and base64 in JSON.
func (g *tokenGen) scalar(v any) []byte {
	marshal := cbor.Marshal
	if g.asJSON {
		marshal = json.Marshal
	}
	out, err := marshal(v)
	if err != nil {
		panic(err) // bug in the generator
	}
	return out
}

func (g *tokenGen) array(items [][]byte) []byte {
	if g.asJSON {
		raw := make([]json.RawMessage, len(items))
		for i, item := range items {
			raw[i] = item
		}
		return g.scalar(raw)
	}
	raw := make([]cbor.RawMessage, len(items))
	for i, item := range items {
		raw[i] = item
	}
	return g.scalar(raw)
}

// mapHeader returns the header of a CBOR map with n entries, with the length
// encoded in size bytes. Size 0 stores it in the initial byte (n must be < 24).
func mapHeader(n, size int) []byte {
	switch size {
	case 0:
		return []byte{0xa0 | byte(n)}
	case 1:
		return []byte{0xb8, byte(n)}
	case 2:
		return binary.BigEndian.AppendUint16([]byte{0xb9}, uint16(n)) //nolint:gosec
	case 4:
		return binary.BigEndian.AppendUint32([]byte{0xba}, uint32(n)) //nolint:gosec
	default:
		panic("unsupported length size") // bug in the generator
	}
}

// mapForms returns all alternative encodings of the provided CBOR map, that only
// differ in how its length is encoded. The last one is of indefinite length.
// Returns nil if buf is not a map, e.g. because it is tagged.
//
// The 8 byte length is left out, as it is not supported by psatoken/encoding.
func mapForms(buf []byte) [][]byte {
	var n int
	var entries []byte

	switch {
	case buf[0] >= 0xa0 && buf[0] <= 0xb7:
		n, entries = int(buf[0]&0x1f), buf[1:]
	case buf[0] == 0xb8:
		n, entries = int(buf[1]), buf[2:]
	case buf[0] == 0xb9:
		n, entries = int(binary.BigEndian.Uint16(buf[1:])), buf[3:]
	default:
		return nil
	}

	var forms [][]byte
	if n <= math.MaxUint8 {
		forms = append(forms, append(mapHeader(n, 1), entries...))
	}
	forms = append(forms,
		append(mapHeader(n, 2), entries...),
		append(mapHeader(n, 4), entries...),
		append(append([]byte{0xbf}, entries...), 0xff),
	)

	return forms
}

// object is assembled by hand, as we want to control the order of the members,
// and to be able to duplicate them.
func (g *tokenGen) object(members []member) []byte {
	if g.asJSON {
		out := []byte{'{'}
		for i, m := range members {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(out, g.scalar(m.name)...)
			out = append(out, ':')
			out = append(out, m.val...)
		}
		return append(out, '}')
	}

	size := 0
	if len(members) > math.MaxUint8 {
		size = 2
	} else if len(members) >= 24 {
		size = 1
	}
	out := mapHeader(len(members), size)
	for _, m := range members {
		out = append(out, g.scalar(m.key)...)
		out = append(out, m.val...)
	}
	return out
}

func (g *tokenGen) bytes(size int) []byte {
	buf := make([]byte, size)
	if size > 0 {
		buf[0] = g.next()
	}
	return buf
}

func (g *tokenGen) text() string {
	texts := []string{
		"sha-256", "", "BL", "1234567890123", "1234567890123-12345",
		"1.2.3", "http://", "https://veraison.example/v1/\u00e9?a=b#c",
		Profile1Name, Profile2Name, RFC9783ProfileName,
	}
	return texts[g.pick(len(texts))]
}

// key generates a map key that is valid CBOR, but not necessarily an int.
func (g *tokenGen) key() any {
	keys := []any{
		-1, 1, 2, 5, 265, "eat-profile", "", uint64(math.MaxUint64), 1.5,
		true, nil, cbor.ByteString("key"), [1]int{1},
	}
	return keys[g.pick(len(keys))]
}

// anything generates a well-formed value unrelated to what the claim expects.
func (g *tokenGen) anything(depth int) []byte {
	n := 8
	if depth > 0 {
		n = 10
		if !g.asJSON {
			n = 11
		}
	}

	switch g.pick(n) {
	case 0:
		if !g.asJSON && g.pick(2) == 1 {
			return []byte{0xf7} // undefined
		}
		return g.scalar(nil)
	case 1:
		return g.scalar(g.uint64())
	case 2:
		return g.scalar(int64(g.uint64())) //nolint:gosec
	case 3:
		return g.scalar(g.text())
	case 4:
		return g.scalar(g.bytes(g.pick(80)))
	case 5:
		return g.scalar(g.pick(2) == 0)
	case 6:
		return g.scalar([]float64{0, 1.5, -1, math.MaxFloat64}[g.pick(4)])
	case 7:
		return g.array(nil)
	case 8:
		items := make([][]byte, g.pick(4))
		for i := range items {
			items[i] = g.anything(depth - 1)
		}
		return g.array(items)
	case 9:
		members := make([]member, g.pick(4))
		for i := range members {
			members[i] = member{g.key(), g.text(), g.anything(depth - 1)}
		}
		return g.object(members)
	default:
		return g.scalar(cbor.RawTag{
			// avoid tags with content rules enforced by the CBOR library
			Number:  1000 + uint64(g.next()),
			Content: g.anything(depth - 1),
		})
	}
}

func (g *tokenGen) sized(valid int) []byte {
	sizes := []int{valid, 0, 1, 7, 8, 9, 16, 17, 24, 25, 31, 32, 33, 48, 64, 65}
	return g.bytes(sizes[g.pick(len(sizes))])
}

// eatBytes encodes the byte strings that profiles other than P1 represent with
// EAT types, which use base64url, rather than base64, in JSON.
func (g *tokenGen) eatBytes(b []byte, profile string) []byte {
	if profile == Profile1Name {
		return g.scalar(b)
	}
	return g.scalar(eat.BinaryData(b))
}

func (g *tokenGen) value(kind claimKind, profile string) []byte {
	switch kind {
	case kindProfile:
		return g.scalar(profile)
	case kindClientID:
		return g.scalar(int32(g.uint64())) //nolint:gosec
	case kindLifecycle:
		return g.scalar(uint16(0x3000) ^ uint16(g.uint64())) //nolint:gosec
	case kindCertRef:
		if g.pick(4) == 0 {
			return g.scalar("1234567890123-12345")
		}
		return g.scalar(g.text())
	case kindSwComponents:
		items := make([][]byte, []int{1, 0, 2, 3}[g.pick(4)])
		for i := range items {
			if g.pick(8) == 7 {
				items[i] = g.anything(2)
			} else {
				items[i] = g.object(g.members(swComponentSpec, profile))
			}
		}
		return g.array(items)
	case kindNoSwMeasurements:
		return g.scalar(uint(1) ^ uint(g.next()))
	case kindNonce:
		if g.pick(8) != 7 {
			return g.eatBytes(g.sized(32), profile)
		}
		items := make([][]byte, g.pick(4))
		for i := range items {
			if g.pick(4) == 3 {
				items[i] = g.anything(1)
			} else {
				items[i] = g.eatBytes(g.sized(32), profile)
			}
		}
		return g.array(items)
	case kindInstID:
		b := g.sized(InstIDLen)
		if len(b) > 0 {
			b[0] ^= 1 // UEID type RAND, unless the fuzzer says otherwise
		}
		return g.eatBytes(b, profile)
	case kindText:
		return g.scalar(g.text())
	default: // kindImplID, kindBootSeed, kindHash
		return g.scalar(g.sized(32))
	}
}

func (g *tokenGen) members(specs []claimSpec, profile string) []member {
	var out []member
	for _, spec := range specs {
		// sw components and no-sw-measurements are mutually exclusive,
		// so the valid choice for the latter is to leave it out.
		action := g.pick(16)
		if spec.kind == kindNoSwMeasurements {
			action ^= 15
		}

		switch action {
		case 15: // missing
			continue
		case 14: // wrong type
			out = append(out, member{spec.key, spec.name, g.anything(3)})
		case 13: // explicit null
			out = append(out, member{spec.key, spec.name, g.scalar(nil)})
		default:
			out = append(out, member{spec.key, spec.name, g.value(spec.kind, profile)})
		}
	}

	switch g.pick(16) {
	case 15: // duplicate member
		if len(out) > 0 {
			out = append(out, out[g.pick(len(out))])
		}
	case 14: // unknown member
		out = append(out, member{g.key(), "unknown", g.anything(3)})
	case 11: // boot seed with the key of another profile, 0 being P2
		other := fuzzProfiles[(g.pick(len(fuzzProfiles))+1)%len(fuzzProfiles)]
		for _, spec := range other.claims {
			if spec.kind == kindBootSeed {
				out = append(out, member{spec.key, spec.name, g.value(spec.kind, other.name)})
			}
		}
	case 12: // more members than fit into the shortest map header
		for i := range 24 + int(g.next()) {
			out = append(out, member{10000 + i, fmt.Sprintf("unknown-%d", i), g.scalar(i)})
		}
	case 13: // claim belonging to another profile
		other := fuzzProfiles[g.pick(len(fuzzProfiles))]
		spec := other.claims[g.pick(len(other.claims))]
		out = append(out, member{spec.key, spec.name, g.value(spec.kind, other.name)})
	}

	return out
}

func (g *tokenGen) token() []byte {
	profile := fuzzProfiles[g.pick(len(fuzzProfiles))]
	shape := g.pick(32)

	if shape == 31 { // not a claims-set at all
		return g.anything(3)
	}

	if shape == 30 { // no claims
		return g.object(nil)
	}

	out := g.object(g.members(profile.claims, profile.name))
	if g.asJSON {
		return out
	}

	switch shape {
	case 29: // tagged
		out = g.scalar(cbor.RawTag{Number: 1000, Content: out})
	case 28: // indefinite length
		forms := mapForms(out)
		out = forms[len(forms)-1]
	}

	return out
}

// exerciseClaims calls everything a relying party could call on decoded, but
// not necessarily valid, claims.
func exerciseClaims(t *testing.T, claims IClaims) {
	validationErr := claims.Validate()

	_, profileErr := claims.GetProfile()
	_, clientIDErr := claims.GetClientID()
	_, lifecycleErr := claims.GetSecurityLifeCycle()
	_, implIDErr := claims.GetImplID()
	_, bootSeedErr := claims.GetBootSeed()
	_, certRefErr := claims.GetCertificationReference()
	scs, scsErr := claims.GetSoftwareComponents()
	_, nonceErr := claims.GetNonce()
	_, instIDErr := claims.GetInstID()
	_, vsiErr := claims.GetVSI()

	for _, sc := range scs {
		_ = sc.Validate()
		_, _ = sc.GetMeasurementType()
		_, _ = sc.GetMeasurementValue()
		_, _ = sc.GetVersion()
		_, _ = sc.GetSignerID()
		_, _ = sc.GetMeasurementDesc()
	}

	_, _ = EncodeClaimsToCBOR(claims)
	_, _ = EncodeClaimsToJSON(claims)

	if validationErr != nil {
		return
	}

	// documented guarantee: once validated, getters only ever fail because
	// an optional claim is missing.
	for _, err := range []error{
		profileErr, clientIDErr, lifecycleErr, implIDErr, bootSeedErr,
		certRefErr, scsErr, nonceErr, instIDErr, vsiErr,
	} {
		require.NoError(t, FilterError(nil, err))
	}

	checkRoundTrip(t, claims)
}

// claimValues returns the results of all getters, so that claims can be compared
// independently of how absent values are represented internally.
func claimValues(claims IClaims) map[string]any {
	values := map[string]any{}
	add := func(name string, value any, err error) {
		if err != nil {
			value = err.Error()
		}
		values[name] = value
	}

	profile, err := claims.GetProfile()
	add("profile", profile, err)
	clientID, err := claims.GetClientID()
	add("client ID", clientID, err)
	lifecycle, err := claims.GetSecurityLifeCycle()
	add("security lifecycle", lifecycle, err)
	implID, err := claims.GetImplID()
	add("implementation ID", implID, err)
	bootSeed, err := claims.GetBootSeed()
	add("boot seed", bootSeed, err)
	certRef, err := claims.GetCertificationReference()
	add("certification reference", certRef, err)
	scs, err := claims.GetSoftwareComponents()
	add("software components", scs, err)
	nonce, err := claims.GetNonce()
	add("nonce", nonce, err)
	instID, err := claims.GetInstID()
	add("instance ID", instID, err)
	vsi, err := claims.GetVSI()
	add("verification service indicator", vsi, err)

	return values
}

// checkRoundTrip checks that valid claims can be encoded, and are still valid and
// the same after decoding them again.
func checkRoundTrip(t *testing.T, claims IClaims) {
	expected := claimValues(claims)

	buf, err := ValidateAndEncodeClaimsToCBOR(claims)
	require.NoError(t, err)
	decoded, err := DecodeAndValidateClaimsFromCBOR(buf)
	require.NoError(t, err, "CBOR: %x", buf)
	require.Equal(t, expected, claimValues(decoded), "CBOR: %x", buf)

	// The profile is optional for P1, but DecodeClaimsFromJSON requires it.
	if p1, ok := claims.(*P1Claims); ok && p1.Profile == nil {
		return
	}

	buf, err = ValidateAndEncodeClaimsToJSON(claims)
	require.NoError(t, err)
	decoded, err = DecodeAndValidateClaimsFromJSON(buf)
	require.NoError(t, err, "JSON: %s", buf)
	require.Equal(t, expected, claimValues(decoded), "JSON: %s", buf)
}

func addFuzzSeeds(f *testing.F) {
	for profile := range fuzzProfiles {
		f.Add([]byte{byte(profile)}) // valid token
	}
}

func FuzzClaimsCBOR(f *testing.F) {
	addFuzzSeeds(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		buf := (&tokenGen{data: data}).token()
		require.NoError(t, cbor.Wellformed(buf), "generator bug: %x", buf)

		// RFC9783Claims come with their own map decoder. Also call it
		// directly, as DecodeClaimsFromCBOR rejects some inputs early.
		// How the length of the map is encoded must not make a difference.
		expected := NewRFC9783Claims()
		expectedErr := expected.UnmarshalCBOR(buf)
		for _, form := range mapForms(buf) {
			actual := NewRFC9783Claims()
			actualErr := actual.UnmarshalCBOR(form)
			require.Equal(t, expectedErr, actualErr, "%x vs %x", buf, form)
			require.Equal(t, expected, actual, "%x vs %x", buf, form)
		}

		claims, err := DecodeClaimsFromCBOR(buf)
		if err != nil {
			return
		}
		t.Logf("CBOR: %x", buf)
		exerciseClaims(t, claims)
	})
}

func FuzzClaimsJSON(f *testing.F) {
	addFuzzSeeds(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		buf := (&tokenGen{data: data, asJSON: true}).token()
		require.True(t, json.Valid(buf), "generator bug: %s", buf)

		claims, err := DecodeClaimsFromJSON(buf)
		if err != nil {
			return
		}
		t.Logf("JSON: %s", buf)
		exerciseClaims(t, claims)
	})
}

// FuzzEvidence wraps the generated claims in a (bogusly signed) COSE_Sign1.
func FuzzEvidence(f *testing.F) {
	addFuzzSeeds(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		msg := cose.NewSign1Message()
		msg.Headers.Protected.SetAlgorithm(cose.AlgorithmES256)
		msg.Payload = (&tokenGen{data: data}).token()
		msg.Signature = make([]byte, 64)

		buf, err := msg.MarshalCBOR()
		require.NoError(t, err)

		ev, err := DecodeEvidenceFromCOSE(buf)
		if err != nil {
			return
		}
		t.Logf("COSE: %x", buf)

		_ = ev.GetInstanceID()
		_ = ev.GetImplementationID()
		_, _ = ev.MarshalJSON()
		_ = (&Evidence{}).SetClaims(ev.Claims)
	})
}

// The fuzz targets are pointless if the generator's baseline does not make it
// through decoding, so make sure it does.
func TestTokenGen_baseline_is_valid(t *testing.T) {
	for i, profile := range fuzzProfiles {
		t.Run(profile.name, func(t *testing.T) {
			claims, err := DecodeAndValidateClaimsFromCBOR(
				(&tokenGen{data: []byte{byte(i)}}).token())
			require.NoError(t, err)
			name, err := claims.GetProfile()
			require.NoError(t, err)
			require.Equal(t, profile.name, name)

			_, err = DecodeAndValidateClaimsFromJSON(
				(&tokenGen{data: []byte{byte(i)}, asJSON: true}).token())
			require.NoError(t, err)
		})
	}
}
