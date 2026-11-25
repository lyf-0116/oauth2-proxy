package hmacauth

import (
	"bufio"
	"crypto"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// These correspond to the headers used in bitly/oauth2_proxy#147.
var HEADERS = []string{
	"Content-Length",
	"Content-Md5",
	"Content-Type",
	"Date",
	"Authorization",
	"X-Forwarded-User",
	"X-Forwarded-Email",
	"X-Forwarded-Access-Token",
	"Cookie",
	"Gap-Auth",
}

func TestSupportedHashAlgorithm(t *testing.T) {
	algorithm, err := DigestNameToCryptoHash("sha1")
	assert.Equal(t, err, nil)
	assert.Equal(t, algorithm, crypto.SHA1)
	assert.Equal(t, algorithm.Available(), true)
}

func TestUnsupportedHashAlgorithm(t *testing.T) {
	algorithm, err := DigestNameToCryptoHash("unsupported")
	assert.NotEqual(t, err, nil)
	assert.Equal(t, err.Error(),
		"hmacauth: hash algorithm not supported: unsupported")
	assert.Equal(t, algorithm, crypto.Hash(0))
	assert.Equal(t, algorithm.Available(), false)
}

func TestResultUnsupportedAlgorithmWillCauseNewHmacAuthToPanic(t *testing.T) {
	defer func() {
		err := recover()
		assert.Equal(t, err,
			"hmacauth: hash algorithm #0 is unavailable")
	}()
	NewHmacAuth(crypto.Hash(0), nil, "", nil)
}

func newTestRequest(request ...string) (req *http.Request) {
	reqBuf := bufio.NewReader(
		strings.NewReader(strings.Join(request, "\n")))
	if req, err := http.ReadRequest(reqBuf); err != nil {
		panic(err)
	} else {
		return req
	}
}

func testHmacAuth() HmacAuth {
	return NewHmacAuth(
		crypto.SHA1, []byte("foobar"), "GAP-Signature", HEADERS)
}

// sha1Hmac computes the raw HMAC-SHA1 of a string-to-sign followed by the
// request body, mirroring requestSignature without going through the
// production code path.
func sha1Hmac(key, stringToSign, body string) []byte {
	mac := hmac.New(sha1.New, []byte(key))
	_, _ = mac.Write([]byte(stringToSign))
	_, _ = mac.Write([]byte(body))
	return mac.Sum(nil)
}

// legacyStringToSign reproduces the pre-fix comma-joined encoding so tests can
// mint signatures that older, not-yet-upgraded callers would produce.
func legacyStringToSign(auth HmacAuth, req *http.Request) string {
	return auth.(*hmacAuth).stringToSignV1(req)
}

func TestRequestSignaturePost(t *testing.T) {
	body := `{ "hello": "world!" }`
	req := newTestRequest(
		"POST /foo/bar HTTP/1.1",
		"Content-Length: "+strconv.Itoa(len(body)),
		"Content-MD5: deadbeef",
		"Content-Type: application/json",
		"Date: 2015-09-28",
		"Authorization: trust me",
		"X-Forwarded-User: mbland",
		"X-Forwarded-Email: mbland@acm.org",
		"X-Forwarded-Access-Token: feedbead",
		"Cookie: foo; bar; baz=quux",
		"Gap-Auth: mbland",
		"",
		body,
	)

	h := testHmacAuth()
	expectedStringToSign := "v2\nPOST\n" +
		"1\n" + strconv.Itoa(len(strconv.Itoa(len(body)))) + ":" +
		strconv.Itoa(len(body)) + "\n" +
		"1\n8:deadbeef\n" +
		"1\n16:application/json\n" +
		"1\n10:2015-09-28\n" +
		"1\n8:trust me\n" +
		"1\n6:mbland\n" +
		"1\n14:mbland@acm.org\n" +
		"1\n8:feedbead\n" +
		"1\n18:foo; bar; baz=quux\n" +
		"1\n6:mbland\n" +
		"/foo/bar\n"
	assert.Equal(t, expectedStringToSign, h.StringToSign(req))
	assert.Equal(t, "sha1 "+
		base64.StdEncoding.EncodeToString(sha1Hmac("foobar",
			expectedStringToSign, body)),
		h.RequestSignature(req))

	if requestBody, err := io.ReadAll(req.Body); err != nil {
		panic(err)
	} else {
		assert.Equal(t, string(requestBody), body)
	}
}

func newGetRequest() *http.Request {
	return newTestRequest(
		"GET /foo/bar HTTP/1.1",
		"Date: 2015-09-29",
		"Cookie: foo; bar; baz=quux",
		"Gap-Auth: mbland",
		"",
		"",
	)
}

func TestRequestSignatureGetWithFullUrl(t *testing.T) {
	req := newTestRequest(
		"GET http://localhost/foo/bar?baz=quux%2Fxyzzy#plugh HTTP/1.1",
		"Date: 2015-09-29",
		"Cookie: foo; bar; baz=quux",
		"Gap-Auth: mbland",
		"",
		"",
	)

	h := testHmacAuth()
	expectedStringToSign := "v2\nGET\n" +
		"0\n" +
		"0\n" +
		"0\n" +
		"1\n10:2015-09-29\n" +
		"0\n" +
		"0\n" +
		"0\n" +
		"0\n" +
		"1\n18:foo; bar; baz=quux\n" +
		"1\n6:mbland\n" +
		"/foo/bar?baz=quux%2Fxyzzy#plugh\n"
	assert.Equal(t, expectedStringToSign, h.StringToSign(req))
	assert.Equal(t, "sha1 "+
		base64.StdEncoding.EncodeToString(sha1Hmac("foobar",
			expectedStringToSign, "")),
		h.RequestSignature(req))
}

func TestRequestSignatureGetWithMultipleHeadersWithTheSameName(t *testing.T) {
	// Just using "Cookie:" out of convenience.
	req := newTestRequest(
		"GET /foo/bar HTTP/1.1",
		"Date: 2015-09-29",
		"Cookie: foo",
		"Cookie: bar",
		"Cookie: baz=quux",
		"Gap-Auth: mbland",
		"",
		"",
	)

	h := testHmacAuth()
	expectedStringToSign := "v2\nGET\n" +
		"0\n" +
		"0\n" +
		"0\n" +
		"1\n10:2015-09-29\n" +
		"0\n" +
		"0\n" +
		"0\n" +
		"0\n" +
		"3\n3:foo\n3:bar\n8:baz=quux\n" +
		"1\n6:mbland\n" +
		"/foo/bar\n"
	assert.Equal(t, expectedStringToSign, h.StringToSign(req))
	assert.Equal(t, "sha1 "+
		base64.StdEncoding.EncodeToString(sha1Hmac("foobar",
			expectedStringToSign, "")),
		h.RequestSignature(req))
}

func TestAuthenticateRequestResultNoSignature(t *testing.T) {
	h := testHmacAuth()
	req := newGetRequest()
	result, header, computed := h.AuthenticateRequest(req)
	assert.Equal(t, result, ResultNoSignature)
	assert.Equal(t, header, "")
	assert.Equal(t, computed, "")
}

func TestAuthenticateRequestResultInvalidFormat(t *testing.T) {
	h := testHmacAuth()
	req := newGetRequest()
	badValue := "should be algorithm and digest value"
	req.Header.Set("GAP-Signature", badValue)
	result, header, computed := h.AuthenticateRequest(req)
	assert.Equal(t, result, ResultInvalidFormat)
	assert.Equal(t, header, badValue)
	assert.Equal(t, computed, "")
}

func TestAuthenticateRequestResultUnsupportedAlgorithm(t *testing.T) {
	h := testHmacAuth()
	req := newGetRequest()
	validSignature := h.RequestSignature(req)
	components := strings.Split(validSignature, " ")
	signatureWithResultUnsupportedAlgorithm := "unsupported " +
		components[1]
	req.Header.Set("GAP-Signature", signatureWithResultUnsupportedAlgorithm)
	result, header, computed := h.AuthenticateRequest(req)
	assert.Equal(t, result, ResultUnsupportedAlgorithm)
	assert.Equal(t, header, signatureWithResultUnsupportedAlgorithm)
	assert.Equal(t, computed, "")
}

func TestAuthenticateRequestResultMatch(t *testing.T) {
	h := testHmacAuth()
	req := newGetRequest()
	expected := h.RequestSignature(req)
	h.SignRequest(req)
	result, header, computed := h.AuthenticateRequest(req)
	assert.Equal(t, result, ResultMatch)
	assert.Equal(t, header, expected)
	assert.Equal(t, computed, expected)
}

func TestAuthenticateRequestMismatch(t *testing.T) {
	foobarAuth := testHmacAuth()
	barbazAuth := NewHmacAuth(
		crypto.SHA1, []byte("barbaz"), "GAP-Signature", HEADERS)
	req := newGetRequest()
	foobarAuth.SignRequest(req)
	result, header, computed := barbazAuth.AuthenticateRequest(req)
	assert.Equal(t, result, ResultMismatch)
	assert.Equal(t, header, foobarAuth.RequestSignature(req))
	assert.Equal(t, computed, barbazAuth.RequestSignature(req))
}

func TestStringToSignV2DistinguishesCommaValueFromMultipleValues(t *testing.T) {
	auth := NewHmacAuth(crypto.SHA256, []byte("secret"), "GAP-Signature",
		[]string{"X-Test"})

	multipleValues, _ := http.NewRequest(http.MethodGet, "/path", nil)
	multipleValues.Header.Add("X-Test", "a")
	multipleValues.Header.Add("X-Test", "b")

	singleCommaValue, _ := http.NewRequest(http.MethodGet, "/path", nil)
	singleCommaValue.Header.Add("X-Test", "a,b")

	assert.NotEqual(t, auth.StringToSign(multipleValues),
		auth.StringToSign(singleCommaValue))
	assert.Equal(t, "v2\nGET\n2\n1:a\n1:b\n/path\n",
		auth.StringToSign(multipleValues))
	assert.Equal(t, "v2\nGET\n1\n3:a,b\n/path\n",
		auth.StringToSign(singleCommaValue))
	assert.NotEqual(t, auth.RequestSignature(multipleValues),
		auth.RequestSignature(singleCommaValue))
}

func TestV2SignatureCannotBeReplayedAcrossCommaAmbiguity(t *testing.T) {
	auth := NewHmacAuth(crypto.SHA256, []byte("secret"), "GAP-Signature",
		[]string{"X-Test"})

	legitimate, _ := http.NewRequest(http.MethodGet, "/path", nil)
	legitimate.Header.Add("X-Test", "a")
	legitimate.Header.Add("X-Test", "b")

	forged, _ := http.NewRequest(http.MethodGet, "/path", nil)
	forged.Header.Add("X-Test", "a,b")

	// A signature minted for the two-value request must not validate the
	// single comma-containing-value request under the v2 encoding.
	forged.Header.Set("GAP-Signature", auth.RequestSignature(legitimate))
	result, _, _ := auth.AuthenticateRequest(forged)
	assert.Equal(t, ResultMismatch, result)
}

func TestAuthenticateRequestAcceptsLegacyV1SignatureDuringMigration(t *testing.T) {
	auth := testHmacAuth()
	req := newGetRequest()

	// Mint a signature with the legacy comma-joined string-to-sign, as an
	// older caller would, and confirm the upgraded verifier still accepts it.
	legacySignature := "sha1 " + base64.StdEncoding.EncodeToString(
		sha1Hmac("foobar", legacyStringToSign(auth, req), ""))
	req.Header.Set("GAP-Signature", legacySignature)

	result, headerSignature, _ := auth.AuthenticateRequest(req)
	assert.Equal(t, ResultMatch, result)
	assert.Equal(t, legacySignature, headerSignature)

	// A freshly issued signature uses the v2 encoding and also validates.
	currentReq := newGetRequest()
	auth.SignRequest(currentReq)
	assert.NotEqual(t, legacySignature, auth.SignatureFromHeader(currentReq))
	result, _, _ = auth.AuthenticateRequest(currentReq)
	assert.Equal(t, ResultMatch, result)
}

func TestLegacyV1EncodingRemainsAmbiguousAndMustBeRetired(t *testing.T) {
	auth := NewHmacAuth(crypto.SHA256, []byte("secret"), "GAP-Signature",
		[]string{"X-Test"})

	legitimate, _ := http.NewRequest(http.MethodGet, "/path", nil)
	legitimate.Header.Add("X-Test", "a")
	legitimate.Header.Add("X-Test", "b")

	forged, _ := http.NewRequest(http.MethodGet, "/path", nil)
	forged.Header.Add("X-Test", "a,b")

	// The legacy encoding is inherently ambiguous, so this replay still
	// matches while v1 verification is retained. This documents why v1 must
	// be retired once all callers produce v2 signatures.
	legacySignature := "sha256 " + base64.StdEncoding.EncodeToString(
		sha256Hmac("secret", legacyStringToSign(auth, legitimate), ""))
	forged.Header.Set("GAP-Signature", legacySignature)
	result, _, _ := auth.AuthenticateRequest(forged)
	assert.Equal(t, ResultMatch, result)

	// Under the current encoding the two requests are never interchangeable.
	assert.NotEqual(t, auth.RequestSignature(legitimate),
		auth.RequestSignature(forged))
}

func sha256Hmac(key, stringToSign, body string) []byte {
	mac := hmac.New(crypto.SHA256.New, []byte(key))
	_, _ = mac.Write([]byte(stringToSign))
	_, _ = mac.Write([]byte(body))
	return mac.Sum(nil)
}

func TestAuthenticationResultStringsAreAlignedWithConstants(t *testing.T) {
	results := []AuthenticationResult{
		ResultNoSignature,
		ResultInvalidFormat,
		ResultUnsupportedAlgorithm,
		ResultMatch,
		ResultMismatch,
	}
	for _, result := range results {
		assert.Equal(t, validationResultStrings[result], result.String())
	}
	assert.Equal(t, "ResultMatch", ResultMatch.String())
}

type SignatureAuthenticator struct {
	auth HmacAuth
}

func (v *SignatureAuthenticator) Authenticate(
	w http.ResponseWriter, r *http.Request) {
	result, headerSig, computedSig := v.auth.AuthenticateRequest(r)
	switch result {
	case ResultNoSignature:
		w.Write([]byte("no signature received"))
	case ResultMatch:
		w.Write([]byte("signatures match"))
	case ResultMismatch:
		w.Write([]byte("signatures do not match:" +
			"\n  received: " + headerSig +
			"\n  computed: " + computedSig))
	default:
		panic("Unknown result value: " + result.String())
	}
}

// fakeNetConn simulates an http.Request.Body buffer that will be consumed
// when it is read by the hmacauth.HmacAuth if not handled properly. See:
//
//	https://github.com/18F/hmacauth/pull/4
type fakeNetConn struct {
	reqBody string
}

func (fnc *fakeNetConn) Read(p []byte) (n int, err error) {
	if bodyLen := len(fnc.reqBody); bodyLen != 0 {
		copy(p, fnc.reqBody)
		fnc.reqBody = ""
		return bodyLen, io.EOF
	}
	return 0, io.EOF
}

func TestSendAuthenticatedPostRequestToServer(t *testing.T) {
	key := "foobar"
	payload := `{ "hello": "world!" }`

	auth := NewHmacAuth(crypto.SHA1, []byte(key), "X-Test-Signature", nil)
	authenticator := &SignatureAuthenticator{auth: auth}
	upstream := httptest.NewServer(
		http.HandlerFunc(authenticator.Authenticate))

	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/foo/bar",
		io.NopCloser(&fakeNetConn{reqBody: payload}))
	if err != nil {
		panic(err)
	}
	auth.SignRequest(req)
	if response, err := http.DefaultClient.Do(req); err != nil {
		panic(err)
	} else {
		assert.Equal(t, response.StatusCode, http.StatusOK)
		responseBody, _ := io.ReadAll(response.Body)
		assert.Equal(t, "signatures match", string(responseBody))
	}
}
