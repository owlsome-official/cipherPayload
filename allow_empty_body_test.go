package cipherPayload

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
)

func TestAllowEmptyBodyDefaultRejectsEmptyBody(t *testing.T) {
	cfg := gcmQuickStart()
	methods := []string{fiber.MethodPost, fiber.MethodDelete}

	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			assertRejected(t, cfg, method, "", fiber.MIMEApplicationJSON, invalidPayloadMessage)
		})
	}
}

func TestAllowEmptyBodyTruePermitsTrulyEmptyBody(t *testing.T) {
	cfg := gcmQuickStart()
	cfg.AllowEmptyBody = true

	effect := &commandEffect{}
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Use(New(cfg))
	app.Post("/api/command", effect.handler)

	req := httptest.NewRequest(fiber.MethodPost, "/api/command", nil)
	req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)

	res, err := app.Test(req, -1)
	require.NoError(t, err)
	t.Cleanup(func() { _ = res.Body.Close() })
	respBody, err := io.ReadAll(res.Body)
	require.NoError(t, err)

	require.Equal(t, 1, effect.calls)
	require.Equal(t, http.StatusOK, res.StatusCode, "resp=%s", string(respBody))

	var envelope PayloadBody
	require.NoError(t, json.Unmarshal(respBody, &envelope))
	require.NotEmpty(t, envelope.Payload)

	reader := NewCipher(ModeGCM, KeyPairs{
		AESKeyForEncrypt: cfg.KeyPairs.AESKeyForEncrypt,
		AESKeyForDecrypt: cfg.KeyPairs.AESKeyForEncrypt,
	})
	decrypted, err := reader.Decrypt(envelope.Payload)
	require.NoError(t, err)
	require.Contains(t, decrypted, `"executed":"transfer"`)
}

func TestAllowEmptyBodyTrueStillRejectsNonEmptyInvalidBodies(t *testing.T) {
	cfg := gcmQuickStart()
	cfg.AllowEmptyBody = true
	valid := encryptForServer(ModeGCM, cfg.KeyPairs, `{"action":"transfer","amount":10}`)
	tampered := tamperCiphertext(valid)

	cases := []struct {
		name        string
		body        string
		contentType string
		wantMessage string
	}{
		{name: "empty object", body: `{}`, wantMessage: invalidPayloadMessage},
		{name: "plaintext json", body: `{"action":"transfer"}`, wantMessage: invalidPayloadMessage},
		{name: "empty payload field", body: `{"payload":""}`, wantMessage: invalidPayloadMessage},
		{name: "whitespace body", body: `   `, wantMessage: invalidPayloadMessage},
		{name: "tampered ciphertext", body: payloadEnvelope(tampered), wantMessage: decryptFailMessage},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			contentType := tc.contentType
			if contentType == "" {
				contentType = fiber.MIMEApplicationJSON
			}
			assertRejected(t, cfg, fiber.MethodPost, tc.body, contentType, tc.wantMessage)
		})
	}

	t.Run("oversized gzip expands past body limit", func(t *testing.T) {
		const smallLimit = 64 * 1024
		limitCfg := gcmQuickStart()
		limitCfg.AllowEmptyBody = true

		app := fiber.New(fiber.Config{DisableStartupMessage: true, BodyLimit: smallLimit})
		effect := &commandEffect{}
		app.Use(New(limitCfg))
		app.Post("/api/example", effect.handler)

		plain := expandableBody(fiber.MIMEApplicationJSON, expandedSize(smallLimit))
		var buf bytes.Buffer
		writer, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		require.NoError(t, err)
		_, err = writer.Write(plain)
		require.NoError(t, err)
		require.NoError(t, writer.Close())
		compressed := buf.Bytes()
		require.Less(t, len(compressed), smallLimit)

		req := httptest.NewRequest(fiber.MethodPost, "/api/example", bytes.NewReader(compressed))
		req.Header.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
		req.Header.Set(fiber.HeaderContentEncoding, "gzip")

		res, err := app.Test(req, -1)
		require.NoError(t, err)
		t.Cleanup(func() { _ = res.Body.Close() })
		respBody, err := io.ReadAll(res.Body)
		require.NoError(t, err)

		require.Zero(t, effect.calls)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, "resp=%s", string(respBody))

		var parsed struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		}
		require.NoError(t, json.Unmarshal(respBody, &parsed))
		require.Equal(t, invalidPayloadMessage, parsed.Message)
	})
}