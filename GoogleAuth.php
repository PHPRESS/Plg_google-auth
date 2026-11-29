<?php
declare(strict_types=1);

/**
 * Google でログイン（OpenID Connect の認可コードフロー + PKCE + nonce）
 *
 * 設定は管理画面 /admin/plugin/google-auth で入力し、settings テーブルに plugin.google-auth.* として保存します。
 * ユーザー名には Google アカウントのメールアドレス（確認済みのもの）を使います。
 */
final class GoogleAuth
{
    private const AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
    private const TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
    private const ISSUERS = ['https://accounts.google.com', 'accounts.google.com'];
    private const SESSION_KEY = '_google_auth';
    /** Google 自身が発行するアドレスのドメイン（hd クレームが付かないが、アドレスの持ち主は Google が保証する） */
    private const CONSUMER_DOMAINS = ['gmail.com', 'googlemail.com'];

    public function __construct(private readonly PluginApi $api)
    {
    }

    /* ---------------------------------------------------------------
     * 設定
     * --------------------------------------------------------------- */

    public function clientId(): string
    {
        return $this->api->setting('client_id');
    }

    private function clientSecret(): string
    {
        return $this->api->setting('client_secret');
    }

    public function isConfigured(): bool
    {
        return $this->clientId() !== '' && $this->clientSecret() !== '';
    }

    public function autoRegister(): bool
    {
        return $this->api->setting('auto_register') === '1';
    }

    public function defaultRole(): string
    {
        return Auth::externalRole($this->api->setting('default_role'));
    }

    /** @return list<string> ログインできるメールのドメイン（空ならすべて） */
    public function allowedDomains(): array
    {
        return self::parseDomains($this->api->setting('allowed_domains'));
    }

    private static function parseDomains(string $text): array
    {
        $list = preg_split('/[\s,]+/', strtolower($text), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        return array_values(array_unique(array_map(static fn($d) => ltrim($d, '@'), $list)));
    }

    /** 接続先（テスト用に config.php の plugins.google-auth で差し替え可能） */
    private function endpoint(string $name, string $default): string
    {
        return (string) $this->api->config($name, $default);
    }

    /** ユーザー名（メールアドレス）の正規化。管理画面の事前登録でも使われる */
    public static function normalizeEmail(string $email): ?string
    {
        $email = strtolower(trim($email));
        return strlen($email) <= 254 && filter_var($email, FILTER_VALIDATE_EMAIL) ? $email : null;
    }

    /* ---------------------------------------------------------------
     * ログイン（Auth から呼ばれる）
     * --------------------------------------------------------------- */

    /** Google のログイン画面へ移動 */
    public function start(string $callbackUrl, string $state): never
    {
        $verifier = self::base64url(random_bytes(32));
        $nonce = bin2hex(random_bytes(16));
        $_SESSION[self::SESSION_KEY] = ['verifier' => $verifier, 'nonce' => $nonce, 'redirect_uri' => $callbackUrl];

        $params = [
            'response_type'         => 'code',
            'client_id'             => $this->clientId(),
            'redirect_uri'          => $callbackUrl,
            'scope'                 => 'openid email profile',
            'state'                 => $state,
            'nonce'                 => $nonce,
            'code_challenge'        => self::base64url(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
            'prompt'                => 'select_account',
        ];
        $domains = $this->allowedDomains();
        if (count($domains) === 1) {
            $params['hd'] = $domains[0];   // Google の画面でそのドメインのアカウントを優先表示（確認は callback で行う）
        }
        header('Location: ' . $this->endpoint('auth_endpoint', self::AUTH_ENDPOINT) . '?' . http_build_query($params), true, 302);
        exit;
    }

    /**
     * Google から戻ってきたとき（state は本体が確認済み）。
     * 成功時はユーザー情報、キャンセル・拒否は null、通信できないときは RuntimeException。
     */
    public function callback(string $state): ?array
    {
        $saved = $_SESSION[self::SESSION_KEY] ?? null;
        unset($_SESSION[self::SESSION_KEY]);
        if (!is_array($saved)) {
            return null;
        }
        $code = $_GET['code'] ?? '';
        if (!is_string($code) || $code === '') {
            return null;   // キャンセル（error=access_denied）など
        }

        [$status, $body] = $this->postForm($this->endpoint('token_endpoint', self::TOKEN_ENDPOINT), [
            'grant_type'    => 'authorization_code',
            'code'          => $code,
            'client_id'     => $this->clientId(),
            'client_secret' => $this->clientSecret(),
            'redirect_uri'  => (string) $saved['redirect_uri'],
            'code_verifier' => (string) $saved['verifier'],
        ]);
        $res = json_decode($body, true);
        if ($status >= 500 || !is_array($res)) {
            throw new RuntimeException("Google のトークン取得に失敗しました（HTTP $status）");
        }
        if ($status !== 200 || !is_string($res['id_token'] ?? null)) {
            error_log('Google token error: ' . ($res['error'] ?? '') . ' ' . ($res['error_description'] ?? ''));
            return null;   // invalid_grant など（コードの使い回し・期限切れ・設定違い）
        }

        // ID トークンは Google のトークンエンドポイントから TLS で直接受け取ったので、署名の代わりに TLS で発行元を確認する
        // （OpenID Connect Core 3.1.3.7）。中身（発行元・宛先・期限・nonce・メール確認）はここで確認する。
        $claims = self::decodeJwtPayload($res['id_token']);
        if ($claims === null
            || !in_array($claims['iss'] ?? '', self::ISSUERS, true)
            || ($claims['aud'] ?? '') !== $this->clientId()
            || (int) ($claims['exp'] ?? 0) < time() - 60
            || !is_string($claims['nonce'] ?? null) || !hash_equals((string) $saved['nonce'], $claims['nonce'])) {
            error_log('Google ID token rejected.');
            return null;
        }
        $email = self::normalizeEmail((string) ($claims['email'] ?? ''));
        if ($email === null || ($claims['email_verified'] ?? false) !== true) {
            error_log('Google: email is missing or not verified.');
            return null;
        }
        if (!$this->domainAllowed($email, $claims['hd'] ?? null)) {
            error_log('Google: domain not allowed: ' . $email);
            return null;
        }
        $sub = $claims['sub'] ?? '';
        if (!is_string($sub) || !preg_match('/^[A-Za-z0-9_\-]{1,255}$/', $sub)) {
            error_log('Google: sub is missing.');
            return null;
        }
        $username = $this->usernameForSub($sub, $email);
        if ($username === null) {
            return null;
        }
        return [
            'username'     => $username,
            'display_name' => (string) ($claims['name'] ?? ''),
            'email'        => $email,
        ];
    }

    /**
     * ログインできるドメインか。
     * メールアドレスのドメインに加えて、ID トークンの hd（Google Workspace の組織のドメイン）も一致することを確認する。
     * hd を見ないと、Workspace ではない会社のアドレスで作った個人の Google アカウント
     * （一度メールを受け取れば「確認済み」にできる）でも、そのドメインとして通ってしまう。
     */
    private function domainAllowed(string $email, mixed $hd): bool
    {
        $domains = $this->allowedDomains();
        if (!$domains) {
            return true;
        }
        $domain = substr($email, strrpos($email, '@') + 1);
        if (!in_array($domain, $domains, true)) {
            return false;
        }
        if (in_array($domain, self::CONSUMER_DOMAINS, true)) {
            return true;
        }
        return is_string($hd) && strtolower($hd) === $domain;
    }

    /* ---------------------------------------------------------------
     * Google の固定 ID（sub）とユーザー名の対応
     *
     * ユーザー名は最初にログインしたときのメールアドレスのまま変えず、2 回目以降は sub で同じ人を探す。
     * Google 側でメールアドレスが変わっても同じユーザーとしてログインでき（メールアドレスの欄は新しいものに更新される）、
     * 別の Google アカウントが同じメールアドレスを使うようになっても、元の人のアカウントには入れない。
     * --------------------------------------------------------------- */

    /** ユーザーが削除されたとき（PluginApi::onUserDeleted） */
    public function forgetUser(array $user): void
    {
        if (($user['auth_type'] ?? '') !== 'google') {
            return;
        }
        $this->createTable();
        db_exec('DELETE FROM ' . $this->api->table('subs') . ' WHERE username = ?', [(string) $user['username']]);
    }

    public function createTable(): void
    {
        $this->api->db()->exec('CREATE TABLE IF NOT EXISTS ' . $this->api->table('subs') . ' (
            sub        TEXT NOT NULL PRIMARY KEY,
            username   TEXT NOT NULL UNIQUE COLLATE NOCASE,
            created_at TEXT NOT NULL
        )');
    }

    /** sub に対応するユーザー名。初めての sub ならメールアドレスと結び付ける。使えなければ null */
    private function usernameForSub(string $sub, string $email): ?string
    {
        $this->createTable();
        $table = $this->api->table('subs');
        $known = db_val("SELECT username FROM $table WHERE sub = ?", [$sub]);
        if (is_string($known) && $known !== '') {
            return $known;
        }
        // このメールアドレスが、すでに別の Google アカウントと結び付いている
        if (db_val("SELECT 1 FROM $table WHERE username = ?", [$email])) {
            if (db_val("SELECT 1 FROM users WHERE auth_type = 'google' AND username = ?", [$email])) {
                error_log('Google: email is bound to another Google account: ' . $email);
                return null;
            }
            // 元のユーザーは管理者が削除済み → 結び付けをやり直す
            db_exec("DELETE FROM $table WHERE username = ?", [$email]);
        }
        // 未登録で自動登録もしない人は、ここで結び付けずに終わる（本体が「登録されていません」で拒否する）
        if (!$this->autoRegister() && !db_val("SELECT 1 FROM users WHERE auth_type = 'google' AND username = ?", [$email])) {
            return $email;
        }
        // 初めてのログイン（既存・事前登録のユーザーはここで sub と結び付く）
        db_exec("INSERT INTO $table (sub, username, created_at) VALUES (?, ?, ?)", [$sub, $email, now()]);
        return $email;
    }

    /** @return array{0:int,1:string} */
    private function postForm(string $url, array $fields): array
    {
        $timeout = 10;
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => http_build_query($fields),
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => $timeout,
                CURLOPT_CONNECTTIMEOUT => $timeout,
                CURLOPT_HTTPHEADER     => ['Content-Type: application/x-www-form-urlencoded', 'Accept: application/json'],
            ]);
            $body = curl_exec($ch);
            $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $err = curl_error($ch);
            if ($body === false) {
                throw new RuntimeException('Google に接続できません: ' . $err);
            }
            return [$status, (string) $body];
        }
        $ctx = stream_context_create(['http' => [
            'method'        => 'POST',
            'header'        => "Content-Type: application/x-www-form-urlencoded\r\nAccept: application/json\r\n",
            'content'       => http_build_query($fields),
            'timeout'       => $timeout,
            'ignore_errors' => true,
        ]]);
        $body = @file_get_contents($url, false, $ctx);
        if ($body === false) {
            throw new RuntimeException('Google に接続できません。');
        }
        $status = 0;
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
                $status = (int) $m[1];
            }
        }
        return [$status, $body];
    }

    private static function decodeJwtPayload(string $jwt): ?array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return null;
        }
        $json = base64_decode(strtr($parts[1], '-_', '+/'), true);
        $data = $json !== false ? json_decode($json, true) : null;
        return is_array($data) ? $data : null;
    }

    private static function base64url(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    /* ---------------------------------------------------------------
     * 管理画面 /admin/plugin/google-auth
     * --------------------------------------------------------------- */

    public function page(): void
    {
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
            $this->save();
            redirect('/admin/plugin/google-auth');
        }
        $this->api->adminView('admin', [
            'clientId'       => $this->clientId(),
            'hasSecret'      => $this->clientSecret() !== '',
            'allowedDomains' => implode("\n", $this->allowedDomains()),
            'autoRegister'   => $this->autoRegister(),
            'defaultRole'    => $this->defaultRole(),
            'callbackUrl'    => absolute_url('/login/google/callback'),
            'isPrivate'      => App::isPrivate(),
            'hasBaseUrl'     => trim((string) App::config('base_url', '')) !== '',
        ], 'Google でログイン');
    }

    private function save(): void
    {
        $clientId = trim(input('client_id'));
        $secret = is_string($_POST['client_secret'] ?? null) ? trim($_POST['client_secret']) : '';
        $domains = self::parseDomains(input('allowed_domains'));

        $errors = [];
        if ($clientId !== '' && !preg_match('/^[A-Za-z0-9._\-]{10,200}$/', $clientId)) {
            $errors[] = 'クライアント ID の形式が正しくありません（例: 123-abc.apps.googleusercontent.com）。';
        }
        if ($secret !== '' && !preg_match('/^[\x21-\x7E]{8,200}$/', $secret)) {
            $errors[] = 'クライアントシークレットの形式が正しくありません。';
        }
        foreach ($domains as $d) {
            if (!preg_match('/^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$/', $d)) {
                $errors[] = 'ドメインの形式が正しくありません: ' . $d;
                break;
            }
        }
        if ($errors) {
            foreach ($errors as $err) {
                flash('error', $err);
            }
            with_old(['client_id' => $clientId, 'allowed_domains' => input('allowed_domains'),
                'auto_register' => checked('auto_register') ? '1' : '0', 'default_role' => input('default_role')]);
            return;
        }
        $this->api->saveSetting('client_id', $clientId);
        if ($secret !== '') {
            $this->api->saveSetting('client_secret', $secret);
        } elseif (checked('clear_secret') || $clientId === '') {
            $this->api->saveSetting('client_secret', '');
        }
        $this->api->saveSetting('allowed_domains', implode(',', $domains));
        $this->api->saveSetting('auto_register', checked('auto_register') ? '1' : '0');
        $this->api->saveSetting('default_role', Auth::externalRole(input('default_role')));
        flash('success', $this->isConfigured()
            ? '設定を保存しました。'
            : '設定を保存しました。クライアント ID とシークレットがそろうまで、Google でのログインは表示されません。');
    }
}
