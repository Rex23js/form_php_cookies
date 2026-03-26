<?php
declare(strict_types=1);

session_start();

require_once __DIR__ . '/includes/functions.php';
require_once __DIR__ . '/config/database.php';

tentarRestaurarLoginPorCookie($storage);
redirecionarSeLogado('dashboard.php');

$modosValidos = ['login', 'cadastro'];
$modoAtivo = $_GET['modo'] ?? 'login';
$modoAtivo = in_array($modoAtivo, $modosValidos, true) ? $modoAtivo : 'login';

$alerta = consumirFlash();
$login = [
    'email' => '',
    'lembrar' => false,
];
$cadastro = [
    'nome' => '',
    'email' => '',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $acao = $_POST['acao'] ?? '';

    if ($acao === 'login') {
        $modoAtivo = 'login';
        $login['email'] = normalizarEmail((string) ($_POST['email'] ?? ''));
        $login['lembrar'] = isset($_POST['lembrar']);
        $senha = (string) ($_POST['senha'] ?? '');

        if ($login['email'] === '' || $senha === '') {
            $alerta = ['tipo' => 'error', 'mensagem' => 'Preencha email e senha para entrar.'];
            registrarLog('LOGIN_FAILED', 'Campos obrigatorios ausentes.', ['email' => $login['email']]);
        } elseif (!filter_var($login['email'], FILTER_VALIDATE_EMAIL)) {
            $alerta = ['tipo' => 'error', 'mensagem' => 'Informe um email valido.'];
            registrarLog('LOGIN_FAILED', 'Email invalido informado no login.', ['email' => $login['email']]);
        } else {
            try {
                $usuario = $storage->findUserByEmail($login['email']);

                if ($usuario === null || !password_verify($senha, (string) ($usuario['senha'] ?? ''))) {
                    $alerta = ['tipo' => 'error', 'mensagem' => 'Email ou senha incorretos.'];
                    registrarLog('LOGIN_FAILED', 'Tentativa de login invalida.', ['email' => $login['email']]);
                } else {
                    criarSessaoUsuario($usuario, 'login');
                    $storage->updateLastLogin((int) $usuario['id']);

                    if ($login['lembrar']) {
                        criarLoginPersistente($storage, $usuario);
                    } else {
                        removerLoginPersistenteAtual($storage);
                    }

                    registrarLog(
                        'LOGIN_SUCCESS',
                        'Usuario autenticado com sucesso.',
                        ['user_id' => (int) $usuario['id'], 'email' => $usuario['email']]
                    );

                    definirFlash('success', 'Bem-vindo, ' . $usuario['nome'] . '. Login realizado com sucesso.');
                    redirecionar('dashboard.php');
                }
            } catch (Throwable $exception) {
                $alerta = ['tipo' => 'error', 'mensagem' => 'Nao foi possivel concluir o login agora.'];
                registrarLog('LOGIN_ERROR', 'Falha inesperada no login.', ['erro' => $exception->getMessage()]);
            }
        }
    } elseif ($acao === 'cadastro') {
        $modoAtivo = 'cadastro';
        $cadastro['nome'] = normalizarTexto((string) ($_POST['nome'] ?? ''));
        $cadastro['email'] = normalizarEmail((string) ($_POST['email'] ?? ''));
        $senha = (string) ($_POST['senha'] ?? '');
        $confirmarSenha = (string) ($_POST['confirmar_senha'] ?? '');

        if ($cadastro['nome'] === '' || $cadastro['email'] === '' || $senha === '' || $confirmarSenha === '') {
            $alerta = ['tipo' => 'error', 'mensagem' => 'Preencha todos os campos do cadastro.'];
            registrarLog('REGISTER_FAILED', 'Campos obrigatorios ausentes no cadastro.');
        } elseif (mb_strlen($cadastro['nome']) < 2) {
            $alerta = ['tipo' => 'error', 'mensagem' => 'O nome de usuario precisa ter ao menos 2 caracteres.'];
            registrarLog('REGISTER_FAILED', 'Nome de usuario muito curto.', ['nome' => $cadastro['nome']]);
        } elseif (!filter_var($cadastro['email'], FILTER_VALIDATE_EMAIL)) {
            $alerta = ['tipo' => 'error', 'mensagem' => 'Informe um email valido.'];
            registrarLog('REGISTER_FAILED', 'Email invalido informado no cadastro.', ['email' => $cadastro['email']]);
        } elseif (strlen($senha) < 6) {
            $alerta = ['tipo' => 'error', 'mensagem' => 'A senha precisa ter pelo menos 6 caracteres.'];
            registrarLog('REGISTER_FAILED', 'Senha curta no cadastro.', ['email' => $cadastro['email']]);
        } elseif ($senha !== $confirmarSenha) {
            $alerta = ['tipo' => 'error', 'mensagem' => 'As senhas nao coincidem.'];
            registrarLog('REGISTER_FAILED', 'Confirmacao de senha invalida.', ['email' => $cadastro['email']]);
        } else {
            try {
                $usuarioExistente = $storage->findUserByEmail($cadastro['email']);

                if ($usuarioExistente !== null) {
                    $alerta = ['tipo' => 'error', 'mensagem' => 'Ja existe uma conta cadastrada com esse email.'];
                    registrarLog('REGISTER_FAILED', 'Tentativa de cadastro com email duplicado.', ['email' => $cadastro['email']]);
                } else {
                    $novoUsuario = $storage->createUser(
                        $cadastro['nome'],
                        $cadastro['email'],
                        password_hash($senha, PASSWORD_DEFAULT)
                    );

                    criarSessaoUsuario($novoUsuario, 'cadastro');
                    $storage->updateLastLogin((int) $novoUsuario['id']);

                    registrarLog(
                        'REGISTER_SUCCESS',
                        'Novo usuario cadastrado com sucesso.',
                        ['user_id' => (int) $novoUsuario['id'], 'email' => $novoUsuario['email']]
                    );

                    definirFlash('success', 'Bem-vindo, ' . $novoUsuario['nome'] . '. Cadastro realizado com sucesso.');
                    redirecionar('dashboard.php');
                }
            } catch (Throwable $exception) {
                $alerta = ['tipo' => 'error', 'mensagem' => 'Nao foi possivel concluir o cadastro agora.'];
                registrarLog('REGISTER_ERROR', 'Falha inesperada no cadastro.', ['erro' => $exception->getMessage()]);
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Sistema simples de login em PHP com sessao, cookies e log de eventos.">
    <title>Sistema de Login PHP</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;700;800&family=IBM+Plex+Mono:wght@400;500&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="css/style.css">
</head>
<body>
    <main class="page-shell">
        <section class="hero-panel">
            <span class="section-tag">PHP + sessao + cookies</span>
            <h1>Fluxo simples de autenticacao para entregar na aula.</h1>
            <p class="hero-text">
                Cadastro e login ficam na mesma pagina, a sessao protege o dashboard, o cookie "lembrar-me"
                restaura o acesso e todo evento relevante vai para o arquivo de log.
            </p>

            <div class="feature-grid">
                <article class="feature-card">
                    <h2>Usuarios diferentes</h2>
                    <p>Cada conta fica persistida com nome, email e senha com hash seguro.</p>
                </article>
                <article class="feature-card">
                    <h2>Cookie real</h2>
                    <p>O login persistente usa token aleatorio e nao apenas um email salvo no navegador.</p>
                </article>
                <article class="feature-card">
                    <h2>Log de acessos e erros</h2>
                    <p>Falhas de senha, logout, restauracao por cookie e acessos protegidos sao registrados.</p>
                </article>
            </div>

            <div class="status-strip">
                <span>Versao atual: v<?= e(APP_VERSION) ?></span>
                <span>Persistencia ativa: <?= e($storage->getDriverLabel()) ?></span>
                <span>Log: logs/sistema.log</span>
            </div>
        </section>

        <section class="auth-panel">
            <nav class="auth-switch" aria-label="Alternar formulario">
                <a href="index.php?modo=login" class="tab-link <?= $modoAtivo === 'login' ? 'is-active' : '' ?>">Login</a>
                <a href="index.php?modo=cadastro" class="tab-link <?= $modoAtivo === 'cadastro' ? 'is-active' : '' ?>">Cadastro</a>
            </nav>

            <div class="panel-heading">
                <p class="eyebrow"><?= $modoAtivo === 'login' ? 'Entrar no sistema' : 'Criar nova conta' ?></p>
                <h2><?= $modoAtivo === 'login' ? 'Acesse sua conta' : 'Cadastre um novo usuario' ?></h2>
                <p>
                    <?= $modoAtivo === 'login'
                        ? 'Use email, senha e marque lembrar-me se quiser manter o acesso por cookie.'
                        : 'Preencha nome, email e senha para criar sua conta.' ?>
                </p>
            </div>

            <?php if ($alerta !== null): ?>
                <div class="alert alert-<?= e((string) ($alerta['tipo'] ?? 'info')) ?>">
                    <?= e((string) ($alerta['mensagem'] ?? '')) ?>
                </div>
            <?php endif; ?>

            <?php if ($modoAtivo === 'login'): ?>
                <form method="POST" action="index.php?modo=login" class="auth-form">
                    <input type="hidden" name="acao" value="login">

                    <div class="field">
                        <label for="login-email">Email</label>
                        <input
                            type="email"
                            id="login-email"
                            name="email"
                            placeholder="voce@exemplo.com"
                            value="<?= e($login['email']) ?>"
                            autocomplete="email"
                            required
                        >
                    </div>

                    <div class="field">
                        <label for="login-senha">Senha</label>
                        <input
                            type="password"
                            id="login-senha"
                            name="senha"
                            placeholder="Digite sua senha"
                            autocomplete="current-password"
                            required
                        >
                    </div>

                    <label class="checkbox-row">
                        <input type="checkbox" name="lembrar" <?= $login['lembrar'] ? 'checked' : '' ?>>
                        <span>Lembrar-me</span>
                    </label>

                    <button type="submit" class="btn btn-primary">Entrar</button>
                </form>
            <?php else: ?>
                <form method="POST" action="index.php?modo=cadastro" class="auth-form">
                    <input type="hidden" name="acao" value="cadastro">

                    <div class="field">
                        <label for="cadastro-nome">Nome de usuario</label>
                        <input
                            type="text"
                            id="cadastro-nome"
                            name="nome"
                            placeholder="Seu nome"
                            value="<?= e($cadastro['nome']) ?>"
                            autocomplete="username"
                            minlength="2"
                            required
                        >
                    </div>

                    <div class="field">
                        <label for="cadastro-email">Email</label>
                        <input
                            type="email"
                            id="cadastro-email"
                            name="email"
                            placeholder="voce@exemplo.com"
                            value="<?= e($cadastro['email']) ?>"
                            autocomplete="email"
                            required
                        >
                    </div>

                    <div class="field-group">
                        <div class="field">
                            <label for="cadastro-senha">Senha</label>
                            <input
                                type="password"
                                id="cadastro-senha"
                                name="senha"
                                placeholder="Minimo 6 caracteres"
                                autocomplete="new-password"
                                minlength="6"
                                required
                            >
                        </div>

                        <div class="field">
                            <label for="cadastro-confirmar">Confirmar senha</label>
                            <input
                                type="password"
                                id="cadastro-confirmar"
                                name="confirmar_senha"
                                placeholder="Repita a senha"
                                autocomplete="new-password"
                                minlength="6"
                                required
                            >
                        </div>
                    </div>

                    <button type="submit" class="btn btn-primary">Cadastrar</button>
                </form>
            <?php endif; ?>

            <div class="panel-footer">
                <p>Uma pagina so para login e cadastro e totalmente viavel. Aqui o formulario muda apenas pelo modo ativo.</p>
            </div>
        </section>
    </main>
</body>
</html>
