package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"wsartex/db"
)

// Google Authenticator（TOTP）管理 API。
// 登录语义见 authLogin：启用后，该账号登录时「密码」或「6 位动态码」二选一均可
// （用户选择的 B 方案：动态码作为密码的替代凭据，而非强制叠加的第二因子）。
//
// 路由（见 server.go）：
//   POST /api/rbac/users/{id}/totp/setup    生成密钥，返回 otpauth URI（出二维码），尚未启用
//   POST /api/rbac/users/{id}/totp/confirm  校验一次 6 位码后启用，返回一次性恢复码
//   POST /api/rbac/users/{id}/totp/disable  关闭并清空密钥/恢复码
//
// 权限：管理员可管理任何账号；普通用户仅能管理自己（auth:self）。

const totpIssuer = "VERTEX"
const recoveryCodeCount = 10

// totpCipherKey 由 jwt.key 派生一个 32 字节 AES-256 密钥。jwt.key 不在可浏览工作区，
// 这样 totp_secret 落库即为密文，单独拿到数据库也算不出动态码。
func (s *Server) totpCipherKey() []byte {
	h := sha256.Sum256(s.jwtKey)
	return h[:]
}

func encryptSecret(key []byte, plain string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

func decryptSecret(key []byte, enc string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("密文过短")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// canManageTOTP 返回 true 当请求者是管理员，或正在操作自己的账号。
func (s *Server) canManageTOTP(r *http.Request, targetUserID string) bool {
	a := CurrentAccess(r)
	if a == nil {
		return false
	}
	if a.User.ID == targetUserID {
		return true
	}
	if a.Permissions["*"] {
		return true
	}
	for _, role := range a.Roles {
		if role.ID == db.RBACRoleAdmin {
			return true
		}
	}
	return false
}

func otpauthURI(account, secret string) string {
	label := url.PathEscape(totpIssuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", totpIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// newRecoveryCodes 生成 n 个人类可读的一次性恢复码（形如 abcde-fghij），
// 返回明文（仅展示一次）与对应 bcrypt 哈希（落库）。
func newRecoveryCodes(n int) (plains []string, hashes []string, err error) {
	const alpha = "abcdefghijkmnpqrstuvwxyz23456789" // 去掉易混字符 l/o/0/1
	enc := base32.NewEncoding(alpha).WithPadding(base32.NoPadding)
	for i := 0; i < n; i++ {
		buf := make([]byte, 7)
		if _, err = rand.Read(buf); err != nil {
			return nil, nil, err
		}
		s := strings.ToLower(enc.EncodeToString(buf))
		if len(s) < 10 {
			s = (s + "aaaaaaaaaa")[:10]
		}
		code := s[:5] + "-" + s[5:10]
		h, herr := bcrypt.GenerateFromPassword([]byte(normalizeRecoveryCode(code)), bcrypt.DefaultCost)
		if herr != nil {
			return nil, nil, herr
		}
		plains = append(plains, code)
		hashes = append(hashes, string(h))
	}
	return plains, hashes, nil
}

func normalizeRecoveryCode(c string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(c), "-", ""))
}

// POST /api/rbac/users/{id}/totp/setup
func (s *Server) totpSetup(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !s.canManageTOTP(r, id) {
		writeErr(w, 403, "只能管理自己的认证器，或需要管理员权限")
		return
	}
	user, err := pg.GetRBACUserByID(id)
	if err != nil || user == nil {
		writeErr(w, 404, "用户不存在")
		return
	}
	secret, err := db.NewTOTPSecret()
	if err != nil {
		writeErr(w, 500, "生成密钥失败")
		return
	}
	enc, err := encryptSecret(s.totpCipherKey(), secret)
	if err != nil {
		writeErr(w, 500, "密钥加密失败")
		return
	}
	if err := pg.SetUserTOTPSecret(id, enc); err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	pg.RecordAudit(auditActor(r), "auth", "totp_setup", "success", clientIP(r), "生成 TOTP 密钥 "+user.Username, map[string]any{"user_id": id})
	// 明文 secret 仅在这一步返回，用于前端出二维码/手动录入；确认启用后不再下发。
	writeJSON(w, 200, map[string]any{
		"secret":      secret,
		"otpauth_uri": otpauthURI(user.Username, secret),
		"issuer":      totpIssuer,
		"account":     user.Username,
	})
}

// POST /api/rbac/users/{id}/totp/confirm  body: {code}
func (s *Server) totpConfirm(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !s.canManageTOTP(r, id) {
		writeErr(w, 403, "只能管理自己的认证器，或需要管理员权限")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	encSecret, _, _, err := pg.GetUserTOTP(id)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if encSecret == "" {
		writeErr(w, 400, "请先生成密钥")
		return
	}
	secret, err := decryptSecret(s.totpCipherKey(), encSecret)
	if err != nil {
		writeErr(w, 500, "密钥解密失败")
		return
	}
	ok, step := db.TOTPVerify(secret, req.Code, time.Now(), 1)
	if !ok {
		pg.RecordAudit(auditActor(r), "auth", "totp_confirm", "fail", clientIP(r), "TOTP 确认码错误", map[string]any{"user_id": id})
		writeErr(w, 401, "验证码错误，请用最新的 6 位码")
		return
	}
	if err := pg.ConfirmUserTOTP(id, step); err != nil {
		writeErr(w, 500, "启用失败: "+err.Error())
		return
	}
	plains, hashes, err := newRecoveryCodes(recoveryCodeCount)
	if err != nil {
		writeErr(w, 500, "恢复码生成失败")
		return
	}
	if err := pg.SetRecoveryCodes(id, hashes); err != nil {
		writeErr(w, 500, "恢复码保存失败: "+err.Error())
		return
	}
	pg.RecordAudit(auditActor(r), "auth", "totp_enable", "success", clientIP(r), "启用 Google Authenticator", map[string]any{"user_id": id})
	// 恢复码明文仅此一次返回。
	writeJSON(w, 200, map[string]any{"ok": true, "recovery_codes": plains})
}

// POST /api/rbac/users/{id}/totp/disable
func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !s.canManageTOTP(r, id) {
		writeErr(w, 403, "只能管理自己的认证器，或需要管理员权限")
		return
	}
	if err := pg.DisableUserTOTP(id); err != nil {
		writeErr(w, 500, "关闭失败: "+err.Error())
		return
	}
	pg.RecordAudit(auditActor(r), "auth", "totp_disable", "success", clientIP(r), "关闭 Google Authenticator", map[string]any{"user_id": id})
	writeJSON(w, 200, map[string]any{"ok": true})
}
