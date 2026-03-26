<?php
declare(strict_types=1);

require_once __DIR__ . '/AuthStorage.php';

const APP_VERSION = '2.0.0';
const REMEMBER_COOKIE_NAME = 'remember_token';
const REMEMBER_DURATION = 2592000;

function iniciarSessaoSeNecessario(): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
}

function e(string $valor): string
{
    return htmlspecialchars($valor, ENT_QUOTES, 'UTF-8');
}

function normalizarTexto(string $valor): string
{
    $valor = trim($valor);
    $valor = preg_replace('/\s+/', ' ', $valor) ?? $valor;
    return $valor;
}

function normalizarEmail(string $email): string
{
    return mb_strtolower(trim($email));
}

function registrarLog(string $tipo, string $mensagem, array $contexto = []): void
{
    $logDir = __DIR__ . '/../logs';
    $logFile = $logDir . '/sistema.log';

    if (!is_dir($logDir)) {
        mkdir($logDir, 0755, true);
    }

    $ip = $_SERVER['REMOTE_ADDR'] ?? 'CLI';
    $sid = session_status() === PHP_SESSION_ACTIVE ? session_id() : 'sem-sessao';
    $linha = sprintf(
        '[%s] [v%s] %s | %s | IP: %s | SID: %s',
        date('Y-m-d H:i:s'),
        APP_VERSION,
        $tipo,
        $mensagem,
        $ip,
        $sid
    );

    if ($contexto !== []) {
        $linha .= ' | CTX: ' . json_encode($contexto, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    file_put_contents($logFile, $linha . PHP_EOL, FILE_APPEND | LOCK_EX);
}

function definirFlash(string $tipo, string $mensagem): void
{
    iniciarSessaoSeNecessario();
    $_SESSION['flash'] = [
        'tipo' => $tipo,
        'mensagem' => $mensagem,
    ];
}

function consumirFlash(): ?array
{
    iniciarSessaoSeNecessario();

    if (!isset($_SESSION['flash'])) {
        return null;
    }

    $flash = $_SESSION['flash'];
    unset($_SESSION['flash']);

    return is_array($flash) ? $flash : null;
}

function redirecionar(string $destino): void
{
    header('Location: ' . $destino);
    exit;
}

function usuarioEstaLogado(): bool
{
    iniciarSessaoSeNecessario();
    return isset($_SESSION['usuario_id']);
}

function criarSessaoUsuario(array $usuario, string $origem): void
{
    iniciarSessaoSeNecessario();
    session_regenerate_id(true);

    $_SESSION['usuario_id'] = (int) ($usuario['id'] ?? 0);
    $_SESSION['usuario_nome'] = (string) ($usuario['nome'] ?? '');
    $_SESSION['usuario_email'] = (string) ($usuario['email'] ?? '');
    $_SESSION['login_time'] = date('Y-m-d H:i:s');
    $_SESSION['auth_source'] = $origem;
}

function verificarSessao(): void
{
    if (!usuarioEstaLogado()) {
        registrarLog('SESSION_ERROR', 'Tentativa de acesso sem sessao ativa.');
        definirFlash('error', 'Sua sessao expirou. Faca login novamente.');
        redirecionar('index.php?modo=login');
    }
}

function redirecionarSeLogado(string $destino = 'dashboard.php'): void
{
    if (usuarioEstaLogado()) {
        redirecionar($destino);
    }
}

function cookieOptions(int $expira): array
{
    $seguro = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';

    return [
        'expires' => $expira,
        'path' => '/',
        'secure' => $seguro,
        'httponly' => true,
        'samesite' => 'Lax',
    ];
}

function definirCookieLembrar(string $valor, int $expira): void
{
    setcookie(REMEMBER_COOKIE_NAME, $valor, cookieOptions($expira));
    $_COOKIE[REMEMBER_COOKIE_NAME] = $valor;
}

function limparCookieLembrar(): void
{
    setcookie(REMEMBER_COOKIE_NAME, '', cookieOptions(time() - 3600));
    unset($_COOKIE[REMEMBER_COOKIE_NAME]);
}

function extrairTokenLembrar(): ?array
{
    $cookie = $_COOKIE[REMEMBER_COOKIE_NAME] ?? '';

    if ($cookie === '') {
        return null;
    }

    $partes = explode(':', $cookie, 2);

    if (count($partes) !== 2) {
        return null;
    }

    [$selector, $validator] = $partes;

    if (!ctype_xdigit($selector) || !ctype_xdigit($validator)) {
        return null;
    }

    return [
        'selector' => $selector,
        'validator' => $validator,
    ];
}

function removerLoginPersistenteAtual(AuthStorage $storage): void
{
    $token = extrairTokenLembrar();

    if ($token !== null) {
        $storage->deleteRememberTokenBySelector($token['selector']);
    }

    limparCookieLembrar();
}

function criarLoginPersistente(AuthStorage $storage, array $usuario, bool $registrarEvento = true): void
{
    $usuarioId = (int) ($usuario['id'] ?? 0);

    if ($usuarioId <= 0) {
        return;
    }

    $storage->deleteExpiredRememberTokens();
    $storage->deleteRememberTokensByUser($usuarioId);

    $selector = bin2hex(random_bytes(16));
    $validator = bin2hex(random_bytes(32));
    $expiracaoUnix = time() + REMEMBER_DURATION;
    $expiracaoBanco = date('Y-m-d H:i:s', $expiracaoUnix);

    $storage->saveRememberToken($usuarioId, $selector, hash('sha256', $validator), $expiracaoBanco);
    definirCookieLembrar($selector . ':' . $validator, $expiracaoUnix);

    if ($registrarEvento) {
        registrarLog(
            'COOKIE_SET',
            'Cookie de lembrar-me criado.',
            ['user_id' => $usuarioId, 'email' => $usuario['email'] ?? '']
        );
    }
}

function tentarRestaurarLoginPorCookie(AuthStorage $storage): void
{
    if (usuarioEstaLogado()) {
        return;
    }

    $token = extrairTokenLembrar();

    if ($token === null) {
        return;
    }

    $storage->deleteExpiredRememberTokens();
    $registro = $storage->findRememberToken($token['selector']);

    if ($registro === null) {
        limparCookieLembrar();
        registrarLog('COOKIE_INVALID', 'Cookie de lembrar-me nao encontrado.');
        return;
    }

    if (($registro['expires_at'] ?? '') <= date('Y-m-d H:i:s')) {
        $storage->deleteRememberTokenBySelector($token['selector']);
        limparCookieLembrar();
        registrarLog('COOKIE_EXPIRED', 'Cookie de lembrar-me expirado.');
        return;
    }

    $hashRecebido = hash('sha256', $token['validator']);
    $hashEsperado = (string) ($registro['token_hash'] ?? '');

    if (!hash_equals($hashEsperado, $hashRecebido)) {
        $storage->deleteRememberTokenBySelector($token['selector']);
        limparCookieLembrar();
        registrarLog('COOKIE_INVALID', 'Token de lembrar-me invalido.', ['selector' => $token['selector']]);
        return;
    }

    $usuario = [
        'id' => (int) ($registro['usuario_id'] ?? 0),
        'nome' => (string) ($registro['nome'] ?? ''),
        'email' => (string) ($registro['email'] ?? ''),
    ];

    criarSessaoUsuario($usuario, 'cookie');
    $storage->updateLastLogin($usuario['id']);
    $storage->deleteRememberTokenBySelector($token['selector']);
    criarLoginPersistente($storage, $usuario, false);

    registrarLog(
        'COOKIE_LOGIN',
        'Sessao restaurada automaticamente por cookie.',
        ['user_id' => $usuario['id'], 'email' => $usuario['email']]
    );
}

function processarLogout(AuthStorage $storage): void
{
    iniciarSessaoSeNecessario();

    $usuarioId = (int) ($_SESSION['usuario_id'] ?? 0);
    $usuarioNome = (string) ($_SESSION['usuario_nome'] ?? '');
    $usuarioEmail = (string) ($_SESSION['usuario_email'] ?? '');
    $token = extrairTokenLembrar();

    if ($token !== null) {
        $storage->deleteRememberTokenBySelector($token['selector']);
    }

    limparCookieLembrar();

    registrarLog(
        'LOGOUT',
        'Usuario encerrou a sessao.',
        ['user_id' => $usuarioId, 'nome' => $usuarioNome, 'email' => $usuarioEmail]
    );

    $_SESSION = [];
    session_regenerate_id(true);
    definirFlash('success', 'Voce saiu do sistema com sucesso.');
}
