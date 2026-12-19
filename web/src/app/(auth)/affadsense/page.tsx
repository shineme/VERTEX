"use client";

import type { FormEvent } from "react";
import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

import { AccessButton, AccessField, AccessFrame } from "../_components/access-frame";

const messages: Record<string, string> = {
  无法连接到服务: "Unable to reach the service.",
  "用户名、密码或动态码错误": "Incorrect username, password or code.",
};

type Method = "password" | "totp";
const REMEMBER_OPTIONS = ["1", "7", "30"] as const;

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [method, setMethod] = useState<Method>("password");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [remember, setRemember] = useState<string>("7");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);

  useEffect(() => {
    const token = auth.getToken();
    if (token) {
      auth.setToken(token);
      window.location.replace("/function/tasks");
      return;
    }
    api
      .authStatus()
      .then(({ initialized }) => {
        if (!initialized) router.replace("/setup");
      })
      .catch(() => setError("无法连接到服务"))
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const body: {
        username: string;
        password?: string;
        totp_code?: string;
        recovery_code?: string;
        remember?: string;
      } = { username, remember };
      if (method === "password") {
        body.password = password;
      } else if (useRecovery) {
        body.recovery_code = code;
      } else {
        body.totp_code = code;
      }
      const { token } = await api.login(body);
      auth.setToken(token, Number(remember) || 7);
      window.location.replace("/function/tasks");
    } catch {
      setError("用户名、密码或动态码错误");
    } finally {
      setLoading(false);
    }
  }

  const canSubmit = method === "password" ? !!password : code.trim().length > 0;

  return (
    <AccessFrame mode="login" checking={checking}>
      {(en) => (
        <form onSubmit={handleSubmit}>
          <AccessField
            id="username"
            label={en ? "Username" : "用户名"}
            english={en}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
          />

          {method === "password" ? (
            <AccessField
              id="password"
              label={en ? "Password" : "密码"}
              english={en}
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              autoFocus
              placeholder={en ? "Enter your password" : "请输入密码"}
            />
          ) : (
            <AccessField
              id="code"
              label={
                useRecovery
                  ? en
                    ? "Recovery code"
                    : "应急恢复码"
                  : en
                    ? "Authenticator code"
                    : "动态验证码"
              }
              english={en}
              inputMode={useRecovery ? "text" : "numeric"}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoComplete="one-time-code"
              autoFocus
              placeholder={
                useRecovery
                  ? en
                    ? "xxxxx-xxxxx"
                    : "输入一个未使用的恢复码"
                  : en
                    ? "6-digit code"
                    : "打开 Google Authenticator，输入 6 位动态码"
              }
            />
          )}

          <div className="v-access__remember">
            <span>{en ? "Keep me signed in" : "保持登录"}</span>
            <div className="v-access__remember-pills" role="group">
              {REMEMBER_OPTIONS.map((d) => (
                <button
                  key={d}
                  type="button"
                  data-selected={remember === d}
                  onClick={() => setRemember(d)}
                >
                  {en ? `${d}d` : `${d}天`}
                </button>
              ))}
            </div>
          </div>

          {error && (
            <p className="v-access__error" role="alert">
              {en ? (messages[error] ?? error) : error}
            </p>
          )}

          <AccessButton loading={loading} disabled={!canSubmit}>
            {loading && (en ? "Signing in…" : "登录中…")}
            {!loading && (en ? "Sign in" : "登录")}
          </AccessButton>

          <div className="v-access__alt">
            {method === "password" ? (
              <button
                type="button"
                onClick={() => {
                  setMethod("totp");
                  setUseRecovery(false);
                  setCode("");
                  setError("");
                }}
              >
                {en ? "Use Google Authenticator" : "使用 Google Authenticator 登录"}
              </button>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setMethod("password");
                    setCode("");
                    setError("");
                  }}
                >
                  {en ? "Use password" : "改用密码登录"}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUseRecovery((v) => !v);
                    setCode("");
                    setError("");
                  }}
                >
                  {useRecovery
                    ? en
                      ? "Use authenticator code"
                      : "改用动态验证码"
                    : en
                      ? "Use a recovery code"
                      : "使用应急恢复码"}
                </button>
              </>
            )}
          </div>
        </form>
      )}
    </AccessFrame>
  );
}
