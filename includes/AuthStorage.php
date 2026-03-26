<?php
declare(strict_types=1);

final class AuthStorage
{
    private string $driver = 'json';
    private string $driverLabel = 'JSON local';
    private ?PDO $pdo = null;
    private string $jsonPath;

    public function __construct(array $config = [])
    {
        $this->jsonPath = $config['json_path'] ?? __DIR__ . '/../storage/auth.json';
        $requestedDriver = strtolower((string) ($config['driver'] ?? 'auto'));

        if ($requestedDriver === 'mysql') {
            $this->bootMysql($config);
            return;
        }

        if ($requestedDriver === 'auto' && extension_loaded('pdo_mysql')) {
            try {
                $this->bootMysql($config);
                return;
            } catch (Throwable $exception) {
                $this->bootJson();
                return;
            }
        }

        $this->bootJson();
    }

    public function getDriver(): string
    {
        return $this->driver;
    }

    public function getDriverLabel(): string
    {
        return $this->driverLabel;
    }

    public function findUserByEmail(string $email): ?array
    {
        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare(
                'SELECT id, nome, email, senha, data_cadastro, ultimo_login FROM usuarios WHERE email = ? LIMIT 1'
            );
            $statement->execute([$email]);
            $user = $statement->fetch();
            return $user ?: null;
        }

        foreach ($this->readJson()['users'] as $user) {
            if (($user['email'] ?? '') === $email) {
                return $user;
            }
        }

        return null;
    }

    public function findUserById(int $userId): ?array
    {
        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare(
                'SELECT id, nome, email, senha, data_cadastro, ultimo_login FROM usuarios WHERE id = ? LIMIT 1'
            );
            $statement->execute([$userId]);
            $user = $statement->fetch();
            return $user ?: null;
        }

        foreach ($this->readJson()['users'] as $user) {
            if ((int) ($user['id'] ?? 0) === $userId) {
                return $user;
            }
        }

        return null;
    }

    public function createUser(string $nome, string $email, string $senhaHash): array
    {
        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare('INSERT INTO usuarios (nome, email, senha) VALUES (?, ?, ?)');
            $statement->execute([$nome, $email, $senhaHash]);
            return $this->findUserById((int) $this->pdo->lastInsertId()) ?? [];
        }

        return $this->writeJson(function (array &$data) use ($nome, $email, $senhaHash): array {
            $user = [
                'id' => $data['meta']['next_user_id'],
                'nome' => $nome,
                'email' => $email,
                'senha' => $senhaHash,
                'data_cadastro' => date('Y-m-d H:i:s'),
                'ultimo_login' => null,
            ];

            $data['meta']['next_user_id']++;
            $data['users'][] = $user;

            return $user;
        });
    }

    public function updateLastLogin(int $userId): void
    {
        $agora = date('Y-m-d H:i:s');

        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare('UPDATE usuarios SET ultimo_login = ? WHERE id = ?');
            $statement->execute([$agora, $userId]);
            return;
        }

        $this->writeJson(function (array &$data) use ($userId, $agora): void {
            foreach ($data['users'] as &$user) {
                if ((int) ($user['id'] ?? 0) === $userId) {
                    $user['ultimo_login'] = $agora;
                    break;
                }
            }
        });
    }

    public function deleteExpiredRememberTokens(): void
    {
        $agora = date('Y-m-d H:i:s');

        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare('DELETE FROM remember_tokens WHERE expires_at <= ?');
            $statement->execute([$agora]);
            return;
        }

        $this->writeJson(function (array &$data) use ($agora): void {
            $data['remember_tokens'] = array_values(array_filter(
                $data['remember_tokens'],
                static fn (array $token): bool => ($token['expires_at'] ?? '') > $agora
            ));
        });
    }

    public function saveRememberToken(int $userId, string $selector, string $tokenHash, string $expiresAt): void
    {
        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare(
                'INSERT INTO remember_tokens (usuario_id, selector, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)'
            );
            $statement->execute([$userId, $selector, $tokenHash, $expiresAt, date('Y-m-d H:i:s')]);
            return;
        }

        $this->writeJson(function (array &$data) use ($userId, $selector, $tokenHash, $expiresAt): void {
            $data['remember_tokens'][] = [
                'id' => $data['meta']['next_token_id'],
                'usuario_id' => $userId,
                'selector' => $selector,
                'token_hash' => $tokenHash,
                'expires_at' => $expiresAt,
                'created_at' => date('Y-m-d H:i:s'),
                'last_used_at' => null,
            ];

            $data['meta']['next_token_id']++;
        });
    }

    public function findRememberToken(string $selector): ?array
    {
        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare(
                'SELECT
                    rt.selector,
                    rt.token_hash,
                    rt.expires_at,
                    rt.last_used_at,
                    u.id AS usuario_id,
                    u.nome,
                    u.email,
                    u.senha
                FROM remember_tokens rt
                INNER JOIN usuarios u ON u.id = rt.usuario_id
                WHERE rt.selector = ?
                LIMIT 1'
            );
            $statement->execute([$selector]);
            $token = $statement->fetch();
            return $token ?: null;
        }

        $data = $this->readJson();

        foreach ($data['remember_tokens'] as $token) {
            if (($token['selector'] ?? '') !== $selector) {
                continue;
            }

            foreach ($data['users'] as $user) {
                if ((int) ($user['id'] ?? 0) === (int) ($token['usuario_id'] ?? 0)) {
                    return [
                        'selector' => $token['selector'],
                        'token_hash' => $token['token_hash'],
                        'expires_at' => $token['expires_at'],
                        'last_used_at' => $token['last_used_at'],
                        'usuario_id' => $user['id'],
                        'nome' => $user['nome'],
                        'email' => $user['email'],
                        'senha' => $user['senha'],
                    ];
                }
            }
        }

        return null;
    }

    public function touchRememberToken(string $selector): void
    {
        $agora = date('Y-m-d H:i:s');

        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare('UPDATE remember_tokens SET last_used_at = ? WHERE selector = ?');
            $statement->execute([$agora, $selector]);
            return;
        }

        $this->writeJson(function (array &$data) use ($selector, $agora): void {
            foreach ($data['remember_tokens'] as &$token) {
                if (($token['selector'] ?? '') === $selector) {
                    $token['last_used_at'] = $agora;
                    break;
                }
            }
        });
    }

    public function deleteRememberTokenBySelector(string $selector): void
    {
        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare('DELETE FROM remember_tokens WHERE selector = ?');
            $statement->execute([$selector]);
            return;
        }

        $this->writeJson(function (array &$data) use ($selector): void {
            $data['remember_tokens'] = array_values(array_filter(
                $data['remember_tokens'],
                static fn (array $token): bool => ($token['selector'] ?? '') !== $selector
            ));
        });
    }

    public function deleteRememberTokensByUser(int $userId): void
    {
        if ($this->driver === 'mysql') {
            $statement = $this->pdo->prepare('DELETE FROM remember_tokens WHERE usuario_id = ?');
            $statement->execute([$userId]);
            return;
        }

        $this->writeJson(function (array &$data) use ($userId): void {
            $data['remember_tokens'] = array_values(array_filter(
                $data['remember_tokens'],
                static fn (array $token): bool => (int) ($token['usuario_id'] ?? 0) !== $userId
            ));
        });
    }

    private function bootMysql(array $config): void
    {
        $host = (string) ($config['host'] ?? '127.0.0.1');
        $port = (string) ($config['port'] ?? '3306');
        $database = (string) ($config['database'] ?? 'login_system');
        $username = (string) ($config['username'] ?? 'root');
        $password = (string) ($config['password'] ?? '');
        $charset = (string) ($config['charset'] ?? 'utf8mb4');
        $collation = (string) ($config['collation'] ?? 'utf8mb4_unicode_ci');

        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ];

        $serverPdo = new PDO(
            sprintf('mysql:host=%s;port=%s;charset=%s', $host, $port, $charset),
            $username,
            $password,
            $options
        );

        $serverPdo->exec(
            sprintf(
                'CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s COLLATE %s',
                str_replace('`', '``', $database),
                $charset,
                $collation
            )
        );

        $this->pdo = new PDO(
            sprintf('mysql:host=%s;port=%s;dbname=%s;charset=%s', $host, $port, $database, $charset),
            $username,
            $password,
            $options
        );

        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS usuarios (
                id INT AUTO_INCREMENT PRIMARY KEY,
                nome VARCHAR(100) NOT NULL,
                email VARCHAR(150) NOT NULL UNIQUE,
                senha VARCHAR(255) NOT NULL,
                data_cadastro DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                ultimo_login DATETIME NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );

        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS remember_tokens (
                id INT AUTO_INCREMENT PRIMARY KEY,
                usuario_id INT NOT NULL,
                selector CHAR(32) NOT NULL UNIQUE,
                token_hash CHAR(64) NOT NULL,
                expires_at DATETIME NOT NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_used_at DATETIME NULL,
                INDEX idx_remember_expires (expires_at),
                CONSTRAINT fk_remember_usuario
                    FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
                    ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );

        $this->driver = 'mysql';
        $this->driverLabel = 'MySQL';
    }

    private function bootJson(): void
    {
        $directory = dirname($this->jsonPath);

        if (!is_dir($directory)) {
            mkdir($directory, 0755, true);
        }

        if (!file_exists($this->jsonPath)) {
            file_put_contents(
                $this->jsonPath,
                json_encode($this->emptyJsonPayload(), JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
            );
        }

        $this->driver = 'json';
        $this->driverLabel = 'JSON local';
    }

    private function readJson(): array
    {
        $handle = fopen($this->jsonPath, 'c+');

        if ($handle === false) {
            throw new RuntimeException('Nao foi possivel abrir o arquivo de armazenamento.');
        }

        flock($handle, LOCK_SH);
        rewind($handle);
        $contents = stream_get_contents($handle) ?: '';
        flock($handle, LOCK_UN);
        fclose($handle);

        return $this->decodeJson($contents);
    }

    private function writeJson(callable $callback): mixed
    {
        $handle = fopen($this->jsonPath, 'c+');

        if ($handle === false) {
            throw new RuntimeException('Nao foi possivel abrir o arquivo de armazenamento.');
        }

        flock($handle, LOCK_EX);
        rewind($handle);
        $contents = stream_get_contents($handle) ?: '';
        $data = $this->decodeJson($contents);
        $result = $callback($data);

        rewind($handle);
        ftruncate($handle, 0);
        fwrite(
            $handle,
            json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
        );
        fflush($handle);
        flock($handle, LOCK_UN);
        fclose($handle);

        return $result;
    }

    private function decodeJson(string $contents): array
    {
        if ($contents === '') {
            return $this->emptyJsonPayload();
        }

        $decoded = json_decode($contents, true);

        if (!is_array($decoded)) {
            return $this->emptyJsonPayload();
        }

        $decoded['meta'] ??= ['next_user_id' => 1, 'next_token_id' => 1];
        $decoded['users'] ??= [];
        $decoded['remember_tokens'] ??= [];

        return $decoded;
    }

    private function emptyJsonPayload(): array
    {
        return [
            'meta' => [
                'next_user_id' => 1,
                'next_token_id' => 1,
            ],
            'users' => [],
            'remember_tokens' => [],
        ];
    }
}
