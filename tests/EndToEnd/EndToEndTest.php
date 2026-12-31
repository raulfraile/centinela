<?php

declare(strict_types=1);

namespace Centinela\Tests\EndToEnd;

use PHPUnit\Framework\TestCase;

/**
 * Runs PHPStan as a project does: several processes, and the result cache.
 */
final class EndToEndTest extends TestCase
{
    private const EXPECTED = [
        'PdoUserRepository.php:19 centinela.taint.sql Possible SQL injection: $_GET[\'id\'] reaches PDO::query().',
        'Reset.php:13 centinela.weakRandom Possible predictable secret: uniqid() reaches $token.',
        'Reset.php:14 centinela.leak.log Possible leak in a log: Reset::$answer reaches error_log().',
        'UserController.php:18 centinela.taint.html Possible cross-site scripting: $_GET[\'id\'] reaches echo.',
        'helper.php:8 centinela.taint.html Possible cross-site scripting: $_GET[\'name\'] reaches echo.',
        'index.php:3 centinela.weakCipher The cipher "aes-256-ecb" is weak.',
        'index.php:4 centinela.taint.shell Possible command injection: $_GET[\'directory\'] reaches exec().',
    ];

    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir().'/centinela-'.bin2hex(random_bytes(8));
        mkdir($this->directory);
    }

    protected function tearDown(): void
    {
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        /** @var \SplFileInfo $file */
        foreach ($files as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->directory);
    }

    /**
     * @dataProvider provideConfigurations
     */
    public function testAnalysis(string $configuration): void
    {
        $first = $this->analyse($configuration);
        self::assertSame(self::EXPECTED, $first);
        self::assertSame($first, $this->analyse($configuration), 'With the result cache');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideConfigurations(): iterable
    {
        yield 'normal' => ['phpstan.neon'];
        yield 'bleeding edge' => ['bleeding-edge.neon'];
    }

    /**
     * @return list<string>
     */
    private function analyse(string $configuration): array
    {
        $process = proc_open(
            [PHP_BINARY, '-d', 'memory_limit=1G', __DIR__.'/../../vendor/phpstan/phpstan/phpstan', 'analyse', '--no-progress', '--error-format=json', '-c', __DIR__.'/data/'.$configuration, '-a', __DIR__.'/../../vendor/autoload.php'],
            [1 => ['pipe', 'w'], 2 => ['file', $this->directory.'/errors.txt', 'w']],
            $pipes,
            __DIR__,
            ['CENTINELA_TMP' => $this->directory] + getenv(),
        );
        self::assertIsResource($process);
        $output = (string) stream_get_contents($pipes[1]);
        proc_close($process);

        /** @var array{files: array<string, array{messages: list<array{message: string, line: int, identifier: string}>}>}|null $result */
        $result = json_decode($output, true);
        self::assertIsArray($result, $output.file_get_contents($this->directory.'/errors.txt'));

        $errors = [];
        foreach ($result['files'] as $file => $data) {
            foreach ($data['messages'] as $message) {
                $errors[] = basename($file).':'.$message['line'].' '.$message['identifier'].' '.$message['message'];
            }
        }
        sort($errors);

        return $errors;
    }
}
