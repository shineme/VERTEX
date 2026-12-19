package db

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// TOTP（RFC 6238）—— Google Authenticator 用的就是这套：HMAC-SHA1、30s 步长、6 位。
// 这里内联实现，避免引第三方 OTP 库（本仓库是 vendored + CGO 关的 amd64 交叉编译，
// 多一个依赖就多一次 go mod vendor 的维护面）。
//
// 密钥本身的"加密存储"在 server 层完成（用 jwt.key 派生的 AES-GCM 包一层再落库），
// db 层只把 totp_secret 当作不透明字符串存取——所以这里的纯算法函数只接收已解密的
// base32 明文密钥，绝不触碰密文。

const totpStep = 30 // 秒
const totpDigits = 6

var totpB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret 生成一个 20 字节随机密钥的 base32(无填充) 表示——与 Authenticator 兼容。
func NewTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return totpB32.EncodeToString(buf), nil
}

// hotp 计算给定计数器的 6 位码。
func hotp(key []byte, counter uint64) string {
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(ctr[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off]&0x7f) << 24) | (uint32(sum[off+1]) << 16) |
		(uint32(sum[off+2]) << 8) | uint32(sum[off+3])
	return fmt.Sprintf("%0*d", totpDigits, bin%1_000_000)
}

// totpStepAt 返回某时刻对应的 30s 时间步。
func totpStepAt(t time.Time) int64 { return t.Unix() / totpStep }

// TOTPAt 返回 secret 在时刻 t 的 6 位码与对应时间步。
func TOTPAt(secret string, t time.Time) (string, int64, error) {
	key, err := totpB32.DecodeString(normalizeB32(secret))
	if err != nil {
		return "", 0, fmt.Errorf("totp 密钥格式错误: %w", err)
	}
	step := totpStepAt(t)
	return hotp(key, uint64(step)), step, nil
}

// TOTPVerify 在 now 的 ±skew 个时间步窗口内校验 code，命中返回 (true, 命中的时间步)。
// 命中步会交给 ClaimTOTPStep 做防重放（同一个或更早的码不能再次使用）。
func TOTPVerify(secret, code string, now time.Time, skew int) (bool, int64) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return false, 0
	}
	key, err := totpB32.DecodeString(normalizeB32(secret))
	if err != nil {
		return false, 0
	}
	base := totpStepAt(now)
	for d := -skew; d <= skew; d++ {
		step := base + int64(d)
		if step < 0 {
			continue
		}
		if hmacEqual(hotp(key, uint64(step)), code) {
			return true, step
		}
	}
	return false, 0
}

func normalizeB32(s string) string {
	return strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
}

// hmacEqual 常量时间比较两个等长 6 位码，避免计时侧信道。
func hmacEqual(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

// ---------------------------------------------------------------------------
// 存储层：totp_secret 由 server 层加密后作为不透明串存取。
// ---------------------------------------------------------------------------

// SetUserTOTPSecret 写入（尚未启用的）密钥，重置确认状态、防重放游标与恢复码。
// 启用动作由 ConfirmUserTOTP 完成——先扫码再校验一次 6 位码才算数。
func (d *DB) SetUserTOTPSecret(userID, secretStored string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE rbac_users
		SET totp_secret=$1, totp_enabled=false, totp_confirmed_at=NULL, totp_last_step=0, updated_at=now()
		WHERE id=$2`, secretStored, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM rbac_user_recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// ConfirmUserTOTP 把密钥标记为已确认启用，并把防重放游标推到确认时用掉的时间步。
func (d *DB) ConfirmUserTOTP(userID string, step int64) error {
	_, err := d.Exec(`UPDATE rbac_users
		SET totp_enabled=true, totp_confirmed_at=now(), totp_last_step=$1, updated_at=now()
		WHERE id=$2 AND totp_secret<>''`, step, userID)
	return err
}

// DisableUserTOTP 关闭 TOTP：清空密钥、确认状态与恢复码。
func (d *DB) DisableUserTOTP(userID string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE rbac_users
		SET totp_secret='', totp_enabled=false, totp_confirmed_at=NULL, totp_last_step=0, updated_at=now()
		WHERE id=$1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM rbac_user_recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

// GetUserTOTP 读出存储的（密文）密钥、是否启用、防重放游标。
func (d *DB) GetUserTOTP(userID string) (secretStored string, enabled bool, lastStep int64, err error) {
	row := d.QueryRow(`SELECT totp_secret, totp_enabled, totp_last_step FROM rbac_users WHERE id=$1`, userID)
	err = row.Scan(&secretStored, &enabled, &lastStep)
	if err == sql.ErrNoRows {
		return "", false, 0, nil
	}
	return secretStored, enabled, lastStep, err
}

// ClaimTOTPStep 原子推进防重放游标：仅当 step 比库里记录的更新时才成功。
// 返回 true 表示这一步此前没用过，可以放行；false 表示重放（同码或更早的码）。
func (d *DB) ClaimTOTPStep(userID string, step int64) (bool, error) {
	res, err := d.Exec(`UPDATE rbac_users SET totp_last_step=$1 WHERE id=$2 AND totp_last_step<$1`, step, userID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RecoveryCodeRow 是一条未使用的恢复码（id + bcrypt 哈希）。
type RecoveryCodeRow struct {
	ID   int64
	Hash string
}

// SetRecoveryCodes 用一组新的 bcrypt 哈希替换该用户的所有恢复码。
func (d *DB) SetRecoveryCodes(userID string, hashes []string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM rbac_user_recovery_codes WHERE user_id=$1`, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(`INSERT INTO rbac_user_recovery_codes(user_id, code_hash) VALUES ($1,$2)`, userID, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListUnusedRecoveryCodes 返回该用户尚未使用的恢复码（id + 哈希）。
func (d *DB) ListUnusedRecoveryCodes(userID string) ([]RecoveryCodeRow, error) {
	rows, err := d.Query(`SELECT id, code_hash FROM rbac_user_recovery_codes WHERE user_id=$1 AND used_at IS NULL`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RecoveryCodeRow
	for rows.Next() {
		var rc RecoveryCodeRow
		if err := rows.Scan(&rc.ID, &rc.Hash); err != nil {
			return nil, err
		}
		out = append(out, rc)
	}
	return out, rows.Err()
}

// MarkRecoveryCodeUsed 原子消费一条恢复码：仅当它仍未使用时成功。
func (d *DB) MarkRecoveryCodeUsed(id int64) (bool, error) {
	res, err := d.Exec(`UPDATE rbac_user_recovery_codes SET used_at=now() WHERE id=$1 AND used_at IS NULL`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CountUnusedRecoveryCodes 返回剩余可用恢复码数量（UI 提示用）。
func (d *DB) CountUnusedRecoveryCodes(userID string) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM rbac_user_recovery_codes WHERE user_id=$1 AND used_at IS NULL`, userID).Scan(&n)
	return n, err
}
