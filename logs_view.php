<?php
declare(strict_types=1);

session_start();

require_once __DIR__ . '/includes/functions.php';
require_once __DIR__ . '/config/database.php';

tentarRestaurarLoginPorCookie($storage);
verificarSessao();

$limite = isset($_GET['limite']) ? (int) $_GET['limite'] : 120;
$limite = max(20, min(500, $limite));

registrarLog(
    'LOG_PAGE_ACCESS',
    'Usuario abriu a pagina de logs.',
    ['user_id' => (int) $_SESSION['usuario_id'], 'limite' => $limite]
);

$caminhoLog = __DIR__ . '/logs/sistema.log';
$linhasExibidas = [];
$totalLinhas = 0;

if (is_file($caminhoLog)) {
    $linhas = file($caminhoLog, FILE_IGNORE_NEW_LINES);
    $totalLinhas = is_array($linhas) ? count($linhas) : 0;
    $recorte = is_array($linhas) ? array_slice($linhas, -$limite) : [];
    $inicio = max(1, $totalLinhas - count($recorte) + 1);

    foreach ($recorte as $indice => $linha) {
        $linhasExibidas[] = [
            'numero' => $inicio + $indice,
            'texto' => $linha,
        ];
    }
}
?>
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Visualizador protegido do log do sistema.">
    <title>Logs do Sistema</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;700;800&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="css/style.css">
</head>
<body>
    <main class="dashboard-shell">
        <section class="dashboard-card">
            <div class="dashboard-top">
                <p class="eyebrow">Log protegido</p>
                <h1>Logs do sistema</h1>
                <p class="dashboard-intro">
                    Esta pagina mostra as ultimas linhas do arquivo `logs/sistema.log` apenas para usuarios autenticados.
                </p>
            </div>

            <div class="log-toolbar">
                <div class="status-strip">
                    <span>Total de linhas: <?= e((string) $totalLinhas) ?></span>
                    <span>Exibindo ate: <?= e((string) $limite) ?></span>
                    <span>Arquivo: logs/sistema.log</span>
                </div>

                <div class="dashboard-actions">
                    <a href="dashboard.php" class="btn btn-secondary">Voltar ao dashboard</a>
                    <a href="logs_view.php?limite=<?= e((string) $limite) ?>" class="btn btn-secondary">Atualizar</a>
                </div>
            </div>

            <?php if ($linhasExibidas === []): ?>
                <div class="alert alert-info">O arquivo de log ainda nao tem linhas registradas.</div>
            <?php else: ?>
                <div class="log-view">
                    <?php foreach ($linhasExibidas as $linha): ?>
                        <div class="log-line">
                            <span class="log-number"><?= e((string) $linha['numero']) ?></span>
                            <code class="log-text"><?= e((string) $linha['texto']) ?></code>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </section>
    </main>
</body>
</html>
