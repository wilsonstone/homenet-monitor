package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"homenet-monitor/internal/model"
)

var secretConfigKeys = map[string]bool{
	"bot_token":   true,
	"webhook_url": true,
	"send_key":    true,
	"device_key":  true,
	"password":    true,
	"secret":      true,
	"auth_header": true,
}

func IsSecretConfigKey(k string) bool {
	return secretConfigKeys[strings.ToLower(strings.TrimSpace(k))]
}

func doJSONPost(ctx context.Context, targetURL string, payload any, extraHeaders map[string]string) error {
	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("通知目标 URL 不合法")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "HomeNet-Monitor/0.2")
	for k, v := range extraHeaders {
		if k != "" && v != "" {
			req.Header.Set(k, v)
		}
	}

	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 6 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 8 * time.Second}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// SendToChannel dispatches a notification through a concrete external channel.
func SendToChannel(ctx context.Context, ch model.AlertChannel, d model.AlertDelivery) error {
	cfg := ch.Config
	title := d.Title
	msg := d.Message
	if d.IsReplayed {
		origTime := time.UnixMilli(d.TriggeredAt).Format("2006-01-02 15:04:05")
		title = "[恢复补发] " + title
		msg = fmt.Sprintf("【断网暂存·网络恢复补发 | 原触发时间 %s】\n%s", origTime, msg)
	}

	switch ch.ChannelType {
	case "telegram":
		token := strings.TrimSpace(cfg["bot_token"])
		chatID := strings.TrimSpace(cfg["chat_id"])
		if token == "" || chatID == "" {
			return errors.New("Telegram 缺少 bot_token 或 chat_id")
		}
		apiBase := strings.TrimRight(strings.TrimSpace(cfg["api_base"]), "/")
		if apiBase == "" {
			apiBase = "https://api.telegram.org"
		}
		endpoint := fmt.Sprintf("%s/bot%s/sendMessage", apiBase, token)
		return doJSONPost(ctx, endpoint, map[string]any{
			"chat_id": chatID,
			"text":    fmt.Sprintf("[%s] %s\n\n%s", strings.ToUpper(d.Severity), title, msg),
		}, nil)

	case "wecom":
		wh := strings.TrimSpace(cfg["webhook_url"])
		if wh == "" {
			return errors.New("企业微信机器人缺少 webhook_url")
		}
		md := fmt.Sprintf("### %s\n> 级别：`%s` | 编号：`%s`\n\n%s", title, d.Severity, d.EventCode, msg)
		return doJSONPost(ctx, wh, map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]string{"content": md},
		}, nil)

	case "serverchan":
		key := strings.TrimSpace(cfg["send_key"])
		if key == "" {
			return errors.New("Server酱缺少 send_key")
		}
		endpoint := fmt.Sprintf("https://sctapi.ftqq.com/%s.send", url.PathEscape(key))
		return doJSONPost(ctx, endpoint, map[string]string{
			"title": title,
			"desp":  msg,
		}, nil)

	case "bark":
		server := strings.TrimRight(strings.TrimSpace(cfg["server_url"]), "/")
		if server == "" {
			server = "https://api.day.app"
		}
		key := strings.TrimSpace(cfg["device_key"])
		if key == "" {
			return errors.New("Bark 缺少 device_key")
		}
		endpoint := server + "/" + url.PathEscape(key)
		return doJSONPost(ctx, endpoint, map[string]any{
			"title": title,
			"body":  msg,
			"group": "HomeNetMonitor",
		}, nil)

	case "email":
		return sendSMTPEmail(cfg, title, msg)

	case "webhook":
		wh := strings.TrimSpace(cfg["url"])
		if wh == "" {
			wh = strings.TrimSpace(cfg["webhook_url"])
		}
		if wh == "" {
			return errors.New("自定义 Webhook 缺少 url")
		}
		payload := map[string]any{
			"event_code":   d.EventCode,
			"rule_key":     d.RuleKey,
			"severity":     d.Severity,
			"title":        title,
			"message":      msg,
			"is_recovery":  d.IsRecovery,
			"is_replayed":  d.IsReplayed,
			"triggered_at": d.TriggeredAt,
		}
		headers := map[string]string{}
		if sec := strings.TrimSpace(cfg["secret"]); sec != "" {
			raw, _ := json.Marshal(payload)
			mac := hmac.New(sha256.New, []byte(sec))
			mac.Write(raw)
			headers["X-HomeNet-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		if ah := strings.TrimSpace(cfg["auth_header"]); ah != "" {
			headers["Authorization"] = ah
		}
		return doJSONPost(ctx, wh, payload, headers)

	default:
		return fmt.Errorf("不支持的通知渠道类型: %s", ch.ChannelType)
	}
}

func sendSMTPEmail(cfg map[string]string, subject, body string) error {
	host := strings.TrimSpace(cfg["smtp_host"])
	port := strings.TrimSpace(cfg["smtp_port"])
	if port == "" {
		port = "587"
	}
	user := strings.TrimSpace(cfg["username"])
	pass := cfg["password"]
	from := strings.TrimSpace(cfg["from"])
	if from == "" {
		from = user
	}
	to := strings.TrimSpace(cfg["to"])
	if host == "" || from == "" || to == "" {
		return errors.New("Email 配置缺少 smtp_host、from 或 to")
	}
	addr := net.JoinHostPort(host, port)
	recipients := []string{}
	for _, r := range strings.Split(to, ",") {
		if r = strings.TrimSpace(r); r != "" {
			recipients = append(recipients, r)
		}
	}
	rawMsg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s\r\n",
		from, strings.Join(recipients, ", "), strings.ReplaceAll(subject, "\r\n", " "), body)

	var auth smtp.Auth
	if user != "" && pass != "" {
		auth = smtp.PlainAuth("", user, pass, host)
	}

	if port == "465" {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp", addr, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		if err != nil {
			return err
		}
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return err
		}
		defer c.Close()
		if auth != nil {
			if err := c.Auth(auth); err != nil {
				return err
			}
		}
		if err := c.Mail(from); err != nil {
			return err
		}
		for _, rcpt := range recipients {
			if err := c.Rcpt(rcpt); err != nil {
				return err
			}
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(rawMsg)); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		return c.Quit()
	}

	return smtp.SendMail(addr, auth, from, recipients, []byte(rawMsg))
}
