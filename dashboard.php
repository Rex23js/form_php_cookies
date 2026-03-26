<?php
declare(strict_types=1);

session_start();

require_once __DIR__ . '/includes/functions.php';
require_once __DIR__ . '/config/database.php';

tentarRestaurarLoginPorCookie($storage);
verificarSessao();

$alerta = consumirFlash();
$nome = (string) ($_SESSION['usuario_nome'] ?? '');
$email = (string) ($_SESSION['usuario_email'] ?? '');
$loginTime = (string) ($_SESSION['login_time'] ?? '');
$origem = (string) ($_SESSION['auth_source'] ?? 'login');
$origemLabel = match ($origem) {
    'cadastro' => 'Cadastro concluido',
    'cookie' => 'Restaurado por cookie',
    default => 'Login manual',
};
$cookieAtivo = extrairTokenLembrar() !== null;

registrarLog(
    'PAGE_ACCESS',
    'Dashboard acessado por usuario autenticado.',
    ['user_id' => (int) $_SESSION['usuario_id'], 'origem' => $origem]
);
?>
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Area protegida do sistema de login PHP.">
    <title>Dashboard</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;700;800&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="css/style.css">
</head>
<body>
    <main class="dashboard-shell">
        <section class="dashboard-card">
            <div class="dashboard-top">
                <p class="eyebrow">Area protegida</p>
                <h1>Bem-vindo, <?= e($nome) ?>.</h1>
                <p class="dashboard-intro">
                    Sua sessao esta valida e o sistema confirmou o acesso antes de liberar esta pagina.
                </p>
            </div>

            <?php if ($alerta !== null): ?>
                <div class="alert alert-<?= e((string) ($alerta['tipo'] ?? 'info')) ?>">
                    <?= e((string) ($alerta['mensagem'] ?? '')) ?>
                </div>
            <?php endif; ?>

            <div class="summary-grid">
                <article class="summary-card">
                    <span class="summary-label">Nome</span>
                    <strong><?= e($nome) ?></strong>
                </article>
                <article class="summary-card">
                    <span class="summary-label">Email</span>
                    <strong><?= e($email) ?></strong>
                </article>
                <article class="summary-card">
                    <span class="summary-label">Inicio da sessao</span>
                    <strong><?= e($loginTime) ?></strong>
                </article>
                <article class="summary-card">
                    <span class="summary-label">Origem da autenticacao</span>
                    <strong><?= e($origemLabel) ?></strong>
                </article>
                <article class="summary-card">
                    <span class="summary-label">Cookie lembrar-me</span>
                    <strong><?= $cookieAtivo ? 'Ativo' : 'Inativo' ?></strong>
                </article>
                <article class="summary-card">
                    <span class="summary-label">ID da sessao</span>
                    <strong class="mono-text"><?= e(session_id()) ?></strong>
                </article>
            </div>

            <div class="detail-grid">
                <article class="detail-card">
                    <h2>O que a sessao esta fazendo</h2>
                    <p>Os dados do usuario ficam guardados no servidor e esta pagina so abre se `usuario_id` existir na sessao atual.</p>
                </article>
                <article class="detail-card">
                    <h2>O que o cookie esta fazendo</h2>
                    <p>Se o navegador voltar sem sessao, o token do cookie tenta restaurar o login de forma segura usando um registro persistente.</p>
                </article>
                <article class="detail-card">
                    <h2>O que vai para o log</h2>
                    <p>Login, cadastro, logout, falhas de senha, cookie invalido e acessos ao dashboard ficam registrados em `logs/sistema.log`.</p>
                </article>
            </div>

            <div class="dashboard-actions">
                <a href="logs_view.php" class="btn btn-secondary">Ver log do sistema</a>
                <a href="logout.php" class="btn btn-danger">Sair do sistema</a>
            </div>
        </section>
    </main>
</body>
</html>
