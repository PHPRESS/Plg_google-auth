<?php
/**
 * @var PluginApi $api
 * @var string $clientId
 * @var bool $hasSecret
 * @var string $allowedDomains
 * @var bool $autoRegister
 * @var string $defaultRole
 * @var string $callbackUrl
 * @var bool $isPrivate
 * @var bool $hasBaseUrl
 */
$hasOld = old('client_id', "\0") !== "\0";
$clientIdVal = $hasOld ? old('client_id') : $clientId;
$domainsVal = $hasOld ? old('allowed_domains') : $allowedDomains;
$autoVal = $hasOld ? old('auto_register') === '1' : $autoRegister;
$roleVal = $hasOld ? Auth::externalRole(old('default_role')) : $defaultRole;
?>
<div class="adm-head">
  <h1 class="adm-head__title">Google でログイン</h1>
</div>

<section class="panel panel--narrow">
  <?php if ($isPrivate): ?>
    <p class="alert alert--error">このサイトは会員限定サイト（site_mode = private）のため、Google でのログインは使われません。一般公開サイトでのみ使われます。</p>
  <?php endif; ?>
  <p class="muted small">
    Google Cloud Console の「API とサービス」→「認証情報」で <strong>OAuth クライアント ID（ウェブ アプリケーション）</strong>を作成し、
    「承認済みのリダイレクト URI」に次の URL を登録してください。
  </p>
  <p><code><?= e($callbackUrl) ?></code></p>
  <p class="form-help">
    <?php if (!$hasBaseUrl): ?><strong>config.php の <code>base_url</code> を設定することをおすすめします</strong>（未設定だと、アクセスされたホスト名から URL を作ります）。<?php else: ?>URL は config.php の <code>base_url</code> から作っています。<?php endif; ?>
    Google は本番では https のリダイレクト URI しか受け付けません（localhost を除く）。
  </p>

  <form method="post" action="<?= e($api->adminUrl()) ?>">
    <?= csrf_field() ?>
    <div class="form-row">
      <label class="form-label" for="ga-id">クライアント ID</label>
      <input class="form-control" type="text" id="ga-id" name="client_id" maxlength="200" autocomplete="off" spellcheck="false"
             placeholder="123456789-xxxx.apps.googleusercontent.com" value="<?= e($clientIdVal) ?>">
    </div>
    <div class="form-row">
      <label class="form-label" for="ga-secret">クライアントシークレット</label>
      <input class="form-control" type="password" id="ga-secret" name="client_secret" maxlength="200" autocomplete="new-password"
             placeholder="<?= $hasSecret ? '設定済み（変更する場合のみ入力）' : '' ?>">
      <?php if ($hasSecret): ?>
        <label class="check"><input type="checkbox" name="clear_secret" value="1"> シークレットを消す</label>
      <?php endif; ?>
      <p class="form-help">サイトの設定値として DB に保存されます（バックアップにも含まれます）。</p>
    </div>
    <div class="form-row">
      <label class="form-label" for="ga-domains">ログインできるメールのドメイン</label>
      <textarea class="form-control" id="ga-domains" name="allowed_domains" rows="3" spellcheck="false" placeholder="example.com"><?= e($domainsVal) ?></textarea>
      <p class="form-help">
        1 行に 1 つ（カンマ区切りも可）。空ならドメインで制限しません。事前登録したユーザーにも適用されます。<br>
        指定できるのは <strong>Google Workspace のドメイン</strong>（その組織が管理するアカウントだけ通します）と <code>gmail.com</code> です。
        Workspace ではないドメインのアドレスで作った個人の Google アカウントは通りません。
      </p>
    </div>
    <div class="form-row">
      <label class="check"><input type="checkbox" name="auto_register" value="1"<?= $autoVal ? ' checked' : '' ?>> 初めてログインした人を自動で登録する</label>
      <p class="form-help">
        オフのときは、管理者が「ユーザー」画面で <strong>Google のユーザー</strong>としてメールアドレスを事前登録した人だけがログインできます。
        オンにする場合は、上のドメインで制限することをおすすめします（制限しないと、Google アカウントを持つ誰でも登録できます）。
      </p>
    </div>
    <div class="form-row">
      <label class="form-label" for="ga-role">自動登録するときのロール</label>
      <select class="form-control" id="ga-role" name="default_role">
        <?= external_role_options($roleVal) ?>
      </select>
    </div>
    <button class="btn btn--primary" type="submit">保存</button>
  </form>
</section>
