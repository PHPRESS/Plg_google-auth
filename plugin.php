<?php
declare(strict_types=1);

/**
 * Google でログイン
 *
 * 一般公開サイト（site_mode = 'public'）で、Google アカウントでログインできるようにします。
 * クライアント ID・シークレットなどは管理画面の「Google でログイン」で設定します。
 * ユーザー名は Google アカウントのメールアドレスです。既定では、管理者が事前登録した人だけがログインできます。
 */
require_once __DIR__ . '/GoogleAuth.php';

return [
    'name'        => 'Google でログイン',
    'version'     => '1.1.0',
    'description' => '一般公開サイトで、Google アカウントでログインできるようにします（OpenID Connect）。ログインできる人は事前登録またはドメインで制限できます。',
    'author'      => 'PHP_Blog',

    // Google の固定 ID（sub）とユーザー名の対応表を作る
    'install' => static function (PluginApi $api): void {
        (new GoogleAuth($api))->createTable();
    },

    'boot' => static function (PluginApi $api): void {
        $google = new GoogleAuth($api);
        $api->adminPage('', 'Google でログイン', static fn() => $google->page(), 'admin');
        // ユーザーを削除したら Google アカウントとの結び付きも消す（同じアドレスで別の人を登録し直せるように）
        $api->onUserDeleted(static fn(array $user) => $google->forgetUser($user));

        if (!$google->isConfigured()) {
            return;
        }
        $api->authProvider('google', [
            'label'         => 'Google',
            'type'          => 'redirect',
            'modes'         => ['public'],
            'button'        => 'Google でログイン',
            'username_hint' => 'Google アカウントのメールアドレス（例: taro@example.com）',
            'normalize'     => static fn(string $email): ?string => GoogleAuth::normalizeEmail($email),
            'start'         => static fn(string $callbackUrl, string $state): never => $google->start($callbackUrl, $state),
            'callback'      => static fn(string $state): ?array => $google->callback($state),
            'auto_register' => $google->autoRegister(),
            'default_role'  => $google->defaultRole(),
        ]);
    },
];
