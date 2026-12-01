<?php

declare(strict_types=1);

namespace Keboola\ObjectEncryptor\Tests;

use Aws\Command;
use Aws\Exception\AwsException;
use Aws\Handler\Guzzle\GuzzleHandler;
use Aws\Kms\Exception\KmsException;
use Aws\Kms\KmsClient;
use Closure;
use Defuse\Crypto\Encoding;
use Defuse\Crypto\Exception\WrongKeyOrModifiedCiphertextException;
use Defuse\Crypto\Key;
use ErrorException;
use Google\ApiCore\ApiException;
use Google\ApiCore\InsecureCredentialsWrapper;
use Google\Auth\HttpHandler\HttpHandlerFactory;
use Google\Cloud\Kms\V1\DecryptResponse;
use Google\Cloud\Kms\V1\KeyManagementServiceClient;
use Google\Protobuf\Internal\GPBDecodeException;
use GuzzleHttp\Client as GuzzleClient;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Exception\TransferException;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Promise\Create;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use Keboola\AzureKeyVaultClient\Authentication\AuthenticatorFactory;
use Keboola\AzureKeyVaultClient\Client;
use Keboola\AzureKeyVaultClient\Exception\ClientException;
use Keboola\AzureKeyVaultClient\Exception\InvalidResponseException;
use Keboola\AzureKeyVaultClient\GuzzleClientFactory;
use Keboola\AzureKeyVaultClient\Responses\SecretBundle;
use Keboola\ObjectEncryptor\EncryptorOptions;
use Keboola\ObjectEncryptor\Exception\ApplicationException;
use Keboola\ObjectEncryptor\Exception\UserException;
use Keboola\ObjectEncryptor\ObjectEncryptor;
use Keboola\ObjectEncryptor\Wrapper\CryptoWrapperInterface;
use Keboola\ObjectEncryptor\Wrapper\GenericAKVWrapper;
use Keboola\ObjectEncryptor\Wrapper\GenericGKMSWrapper;
use Keboola\ObjectEncryptor\Wrapper\GenericKMSWrapper;
use Keboola\ObjectEncryptor\Wrapper\GkmsClientFactory;
use Keboola\ObjectEncryptor\Wrapper\PreviousException;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use ReflectionFunction;
use ReflectionProperty;
use RuntimeException;
use SensitiveParameterValue;
use Throwable;
use TypeError;

/**
 * Runs offline, the cloud SDK clients are real or mocked and never reach the network.
 */
class ExceptionChainTest extends TestCase
{
    // Never pass these as arguments of a test method, they would show up in the stack trace.
    private const PLAIN = 'PLAINTEXT-CANARY-5e1f9a0b';
    private const KEY = 'KEYBYTES-CANARY-0123456789abcdef';
    private const SHORT_KEY = 'SHORTKEY-CANARY!';
    private const WRAPPED = 'WRAPPEDKEY-CANARY-77c3d1';
    private const CLIENT_SECRET = 'CLIENT-SECRET-CANARY-31f0';

    private const KEY_SHAPE = '/def0[0-9a-f]{100,}/';

    private string|false $ignoreArgs;
    private string|false $paramMaxLength;
    /** @var array<string, string|false> */
    private array $environment = [];
    /** @var list<string> */
    private array $temporaryFiles = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->ignoreArgs = ini_set('zend.exception_ignore_args', '0');
        $this->paramMaxLength = ini_set('zend.exception_string_param_max_len', '1000000');
        self::assertNotFalse($this->ignoreArgs);
        self::assertNotFalse($this->paramMaxLength);
    }

    protected function tearDown(): void
    {
        ini_set('zend.exception_ignore_args', (string) $this->ignoreArgs);
        ini_set('zend.exception_string_param_max_len', (string) $this->paramMaxLength);
        foreach ($this->environment as $name => $value) {
            putenv($value === false ? $name : "$name=$value");
        }
        $this->environment = [];
        foreach ($this->temporaryFiles as $file) {
            unlink($file);
        }
        $this->temporaryFiles = [];
        parent::tearDown();
    }

    /**
     * @dataProvider describedExceptionProvider
     */
    public function testReplacementKeepsMessageOfKnownException(Closure $factory): void
    {
        $original = $factory();

        $replacement = PreviousException::withoutValues($original);

        $this->assertReplacement($replacement);
        self::assertSame(get_class($original) . ': provider message', $replacement->getMessage());
        self::assertSame($original->getCode(), $replacement->getCode());
    }

    public function describedExceptionProvider(): iterable
    {
        yield 'Google API' => [fn() => new ApiException('provider message', 7, 'PERMISSION_DENIED')];
        yield 'AWS' => [fn() => new AwsException('provider message', new Command('Decrypt'))];
        yield 'AWS KMS' => [fn() => new KmsException('provider message', new Command('Decrypt'))];
        yield 'Key Vault' => [fn() => new ClientException('provider message', 401)];
        yield 'Defuse' => [fn() => new WrongKeyOrModifiedCiphertextException('provider message')];
        yield 'connection' => [
            fn() => new ConnectException('provider message', new Request('GET', 'https://example.com')),
        ];
    }

    /**
     * @dataProvider undescribedExceptionProvider
     */
    public function testReplacementKeepsOnlyClassOfOtherException(Closure $factory): void
    {
        $original = $factory();

        $replacement = PreviousException::withoutValues($original);

        $this->assertReplacement($replacement);
        self::assertSame(get_class($original), $replacement->getMessage());
    }

    public function undescribedExceptionProvider(): iterable
    {
        yield 'Key Vault response' => [fn() => new InvalidResponseException(self::PLAIN)];
        yield 'protobuf' => [fn() => new GPBDecodeException(self::PLAIN)];
        yield 'type error' => [fn() => new TypeError(self::PLAIN)];
        yield 'transfer' => [fn() => new TransferException(self::PLAIN)];
        yield 'request' => [
            fn() => new RequestException(self::PLAIN, new Request('GET', 'https://example.com')),
        ];
        yield 'unknown' => [fn() => new RuntimeException(self::PLAIN, 12, new RuntimeException(self::PLAIN))];
    }

    public function testLibraryExceptionIsKept(): void
    {
        $application = new ApplicationException('Invalid KMS response.');
        $user = new UserException('Deciphering failed.');

        self::assertSame($application, PreviousException::withoutValues($application));
        self::assertSame($user, PreviousException::withoutValues($user));
    }

    public function testReplacementDoesNotReferenceOriginal(): void
    {
        $replacement = PreviousException::withoutValues(new WrongKeyOrModifiedCiphertextException('message'));

        self::assertInstanceOf(SensitiveParameterValue::class, $replacement->getTrace()[0]['args'][0] ?? null);
    }

    public function testGkmsDecryptClientFailure(): void
    {
        $body = '{"plaintext":"' . base64_encode($this->asciiSafeKey()) . '"';
        $wrapper = $this->getGkmsWrapper($this->getGkmsClient(200, $body));

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getGkmsCipher('payload')));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        $this->assertReplacement($e->getPrevious());
        self::assertSame(GPBDecodeException::class, $e->getPrevious()?->getMessage());
        $this->assertUnreachable($e, ...$this->keyForms());
    }

    public function testGkmsEncryptClientFailure(): void
    {
        $body = '{"ciphertext":"' . base64_encode(self::WRAPPED) . '"';
        $wrapper = $this->getGkmsWrapper($this->getGkmsClient(200, $body));

        $e = $this->catchException(fn() => $wrapper->encrypt(self::PLAIN));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Ciphering failed: ' . GPBDecodeException::class, $e->getMessage());
        $this->assertReplacement($e->getPrevious());
        $this->assertUnreachable($e, self::PLAIN, self::WRAPPED, base64_encode(self::WRAPPED));
        $this->assertNoKey($e);
    }

    public function testGkmsDecryptServiceError(): void
    {
        $body = '{"error":{"code":400,"message":"ciphertext is invalid","status":"INVALID_ARGUMENT"}}';
        $wrapper = $this->getGkmsWrapper($this->getGkmsClient(400, $body));

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getGkmsCipher('payload')));

        self::assertSame(UserException::class, get_class($e));
        $this->assertReplacement($e->getPrevious());
        self::assertStringStartsWith(ApiException::class . ': ', (string) $e->getPrevious()?->getMessage());
        self::assertStringContainsString('ciphertext is invalid', (string) $e->getPrevious()?->getMessage());
        $this->assertUnreachable($e, self::WRAPPED);
    }

    public function testGkmsEncryptServiceError(): void
    {
        $body = '{"error":{"code":403,"message":"Permission denied","status":"PERMISSION_DENIED"}}';
        $wrapper = $this->getGkmsWrapper($this->getGkmsClient(403, $body));

        $e = $this->catchException(fn() => $wrapper->encrypt(self::PLAIN));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertStringStartsWith('Ciphering failed: ', $e->getMessage());
        self::assertStringContainsString('Permission denied', $e->getMessage());
        $this->assertReplacement($e->getPrevious());
        $this->assertUnreachable($e, self::PLAIN);
        $this->assertNoKey($e);
    }

    public function testGkmsDecryptInvalidCipher(): void
    {
        $client = $this->createMock(KeyManagementServiceClient::class);
        $client->method('decrypt')->willReturnCallback(
            fn() => new DecryptResponse(['plaintext' => $this->asciiSafeKey()]),
        );
        $wrapper = $this->getGkmsWrapper($client);

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getGkmsCipher(12345)));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        self::assertNull($e->getPrevious());
        $this->assertUnreachable($e, ...$this->keyForms());
    }

    public function testKmsDecryptServiceError(): void
    {
        $wrapper = $this->getKmsWrapper(
            $this->getKmsClient(400, '{"__type":"InvalidCiphertextException","message":"bad ciphertext"}'),
        );

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getKmsCipher('payload')));

        self::assertSame(UserException::class, get_class($e));
        $this->assertReplacement($e->getPrevious());
        self::assertStringStartsWith(KmsException::class . ': ', (string) $e->getPrevious()?->getMessage());
        self::assertStringContainsString('bad ciphertext', (string) $e->getPrevious()?->getMessage());
        $this->assertUnreachable($e, self::WRAPPED);
    }

    public function testKmsDecryptClientFailure(): void
    {
        $body = '{"KeyId":"key","Plaintext":"' . base64_encode(self::KEY) . '"';
        $wrapper = $this->getKmsWrapper($this->getKmsClient(200, $body));

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getKmsCipher('payload')));

        $this->assertReplacement($e->getPrevious());
        $this->assertUnreachable($e, self::WRAPPED, ...$this->keyForms());
    }

    public function testKmsDecryptInvalidCipher(): void
    {
        $wrapper = $this->getKmsWrapper($this->getKmsClient(200, $this->getKmsReply(self::KEY)));

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getKmsCipher(12345)));

        self::assertSame(UserException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        self::assertNull($e->getPrevious());
        $this->assertUnreachable($e, ...$this->keyForms());
    }

    public function testKmsEncryptServiceError(): void
    {
        $wrapper = $this->getKmsWrapper(
            $this->getKmsClient(400, '{"__type":"AccessDeniedException","message":"denied"}'),
        );

        $e = $this->catchException(fn() => $wrapper->encrypt(self::PLAIN));

        self::assertSame('Ciphering failed: Failed to obtain encryption key.', $e->getMessage());
        $cause = $e->getPrevious();
        self::assertSame(ApplicationException::class, $cause ? get_class($cause) : null);
        $this->assertReplacement($cause?->getPrevious());
        self::assertStringContainsString('denied', (string) $cause?->getPrevious()?->getMessage());
        $this->assertUnreachable($e, self::PLAIN);
    }

    public function testKmsEncryptClientFailure(): void
    {
        $wrapper = $this->getKmsWrapper($this->getKmsClient(200, $this->getKmsReply(self::SHORT_KEY)));

        $e = $this->catchException(fn() => $wrapper->encrypt(self::PLAIN));

        self::assertSame('Ciphering failed: Failed to obtain encryption key.', $e->getMessage());
        $this->assertReplacement($e->getPrevious()?->getPrevious());
        $this->assertUnreachable($e, self::PLAIN, self::SHORT_KEY, bin2hex(self::SHORT_KEY));
    }

    /**
     * @dataProvider clientFailureProvider
     */
    public function testAkvDecryptClientFailure(array $attributes, string $description): void
    {
        $client = $this->createMock(Client::class);
        $client->method('getSecret')->willReturnCallback(fn() => new SecretBundle([
            'id' => 'https://test.vault.azure.net/secrets/name/version',
            'attributes' => $attributes === [] ? 'invalid' : $attributes,
            'value' => $this->getAkvContext(),
        ]));
        $wrapper = $this->getAkvWrapper($client);

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getAkvCipher('payload')));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        $this->assertReplacement($e->getPrevious());
        self::assertSame($description, $e->getPrevious()?->getMessage());
        $this->assertUnreachable($e, ...$this->keyForms());
    }

    public function clientFailureProvider(): iterable
    {
        yield 'first' => [[], TypeError::class];
        yield 'second' => [
            ['recoveryLevel' => 'bogus'],
            ClientException::class . ': Invalid recovery level "bogus"',
        ];
    }

    public function testAkvDecryptServiceError(): void
    {
        $wrapper = $this->getAkvWrapper($this->getFailingAkvClient());

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getAkvCipher('payload')));

        self::assertSame(ApplicationException::class, get_class($e));
        $this->assertReplacement($e->getPrevious());
        self::assertStringContainsString(
            'Failed to get authentication token',
            (string) $e->getPrevious()?->getMessage(),
        );
        $this->assertUnreachable($e, self::CLIENT_SECRET);
    }

    public function testAkvEncryptServiceError(): void
    {
        $wrapper = $this->getAkvWrapper($this->getFailingAkvClient());

        $e = $this->catchException(fn() => $wrapper->encrypt(self::PLAIN));

        self::assertStringStartsWith('Ciphering failed: Failed to get authentication token', $e->getMessage());
        $this->assertReplacement($e->getPrevious());
        $this->assertUnreachable($e, self::CLIENT_SECRET, self::PLAIN);
    }

    public function testAkvDecryptInvalidCipher(): void
    {
        $client = $this->createMock(Client::class);
        $client->method('getSecret')->willReturnCallback(fn() => new SecretBundle([
            'id' => 'https://test.vault.azure.net/secrets/name/version',
            'attributes' => [],
            'value' => $this->getAkvContext(),
        ]));
        $wrapper = $this->getAkvWrapper($client);

        $e = $this->catchException(fn() => $wrapper->decrypt($this->getAkvCipher([1, 2])));

        self::assertSame(ApplicationException::class, get_class($e));
        self::assertSame('Deciphering failed.', $e->getMessage());
        self::assertNull($e->getPrevious());
        $this->assertUnreachable($e, ...$this->keyForms());
    }

    public function testKmsDecryptUnreadableCipher(): void
    {
        $wrapper = $this->getKmsWrapper($this->getKmsClient(200, '{}'));

        $e = $this->catchWithStrictErrorHandler(fn() => $wrapper->decrypt($this->getUnreadableData()));

        self::assertSame(UserException::class, get_class($e));
        self::assertNull($e->getPrevious());
    }

    public function testGkmsDecryptUnreadableCipher(): void
    {
        $wrapper = $this->getGkmsWrapper($this->createMock(KeyManagementServiceClient::class));

        $e = $this->catchWithStrictErrorHandler(fn() => $wrapper->decrypt($this->getUnreadableData()));

        self::assertSame(UserException::class, get_class($e));
        self::assertNull($e->getPrevious());
    }

    public function testAkvDecryptUnreadableCipher(): void
    {
        $wrapper = $this->getAkvWrapper($this->createMock(Client::class));

        $e = $this->catchWithStrictErrorHandler(fn() => $wrapper->decrypt($this->getUnreadableData()));

        self::assertSame(UserException::class, get_class($e));
        self::assertNull($e->getPrevious());
    }

    public function testAkvDecryptUnreadableSecret(): void
    {
        $client = $this->createMock(Client::class);
        $client->method('getSecret')->willReturnCallback(fn() => new SecretBundle([
            'id' => 'https://test.vault.azure.net/secrets/name/version',
            'attributes' => [],
            'value' => $this->getUnreadableData(),
        ]));
        $wrapper = $this->getAkvWrapper($client);

        $e = $this->catchWithStrictErrorHandler(fn() => $wrapper->decrypt($this->getAkvCipher('payload')));

        self::assertSame(ApplicationException::class, get_class($e));
        for ($current = $e; $current !== null; $current = $current->getPrevious()) {
            self::assertNotInstanceOf(ErrorException::class, $current);
        }
        $this->assertUnreachable($e, self::KEY, $this->getUnreadableData());
    }

    /**
     * @dataProvider encryptorFailureProvider
     */
    public function testEncryptorExceptionDoesNotReferenceWrappers(Closure $action): void
    {
        $encryptor = new ObjectEncryptor(new EncryptorOptions(
            stackId: 'stack',
            kmsKeyId: 'key',
            kmsRegion: 'eu-central-1',
            backoffMaxTries: 1,
        ));
        (new ReflectionProperty(ObjectEncryptor::class, 'kmsClient'))->setValue(
            $encryptor,
            $this->getKmsClient(400, '{"__type":"AccessDeniedException","message":"denied"}'),
        );

        $e = $this->catchException(fn() => $action($encryptor));

        $found = [];
        for ($current = $e; $current !== null; $current = $current->getPrevious()) {
            foreach ($current->getTrace() as $frame) {
                $class = $frame['class'] ?? '';
                if (str_starts_with($class, 'PHPUnit\\') || str_starts_with($class, __NAMESPACE__ . '\\')) {
                    continue;
                }
                $seen = [];
                $instances = $this->findInstances(
                    $frame['args'] ?? [],
                    [CryptoWrapperInterface::class, KmsClient::class, KeyManagementServiceClient::class],
                    $seen,
                );
                foreach ($instances as $instance) {
                    $found[] = sprintf('%s::%s %s', $class, $frame['function'], $instance);
                }
            }
        }
        self::assertSame([], $found);
    }

    public function encryptorFailureProvider(): iterable
    {
        yield 'decrypt array' => [
            fn(ObjectEncryptor $encryptor) => $encryptor->decryptGeneric(['key' => ['#a' => 'KBC::Secure::x']]),
        ];
        yield 'decrypt object' => [
            fn(ObjectEncryptor $encryptor) => $encryptor->decryptGeneric((object) ['#a' => 'KBC::Secure::x']),
        ];
        yield 'decrypt string' => [
            fn(ObjectEncryptor $encryptor) => $encryptor->decryptGeneric('not encrypted'),
        ];
        yield 'encrypt array' => [
            fn(ObjectEncryptor $encryptor) => $encryptor->encryptGeneric(['key' => ['#a' => 'value']]),
        ];
        yield 'encrypt object' => [
            fn(ObjectEncryptor $encryptor) => $encryptor->encryptGeneric((object) ['#a' => 'value']),
        ];
    }

    public function testGkmsClientDoesNotLog(): void
    {
        $this->setEnvironment('GOOGLE_SDK_PHP_LOGGING', 'true');
        $this->setEnvironment('GOOGLE_APPLICATION_CREDENTIALS', $this->createServiceAccountFile());

        $client = (new GkmsClientFactory())->createClient(
            new EncryptorOptions(stackId: 'stack', gkmsKeyId: 'key'),
        );

        $seen = [];
        self::assertSame([], $this->findInstances($client, [LoggerInterface::class], $seen));
    }

    private function asciiSafeKey(): string
    {
        return Encoding::saveBytesToChecksummedAsciiSafeString(Key::KEY_CURRENT_VERSION, self::KEY);
    }

    /**
     * @return list<string>
     */
    private function keyForms(): array
    {
        return [
            self::KEY,
            base64_encode(self::KEY),
            bin2hex(self::KEY),
            $this->asciiSafeKey(),
            base64_encode($this->asciiSafeKey()),
            $this->getAkvContext(),
        ];
    }

    private function getAkvContext(): string
    {
        return base64_encode((string) gzcompress(serialize([0 => [], 1 => $this->asciiSafeKey()])));
    }

    private function getUnreadableData(): string
    {
        return base64_encode((string) gzcompress('a:2:{i:0;' . self::KEY));
    }

    private function getKmsCipher(mixed $payload): string
    {
        return base64_encode((string) gzcompress(serialize([$payload, self::WRAPPED])));
    }

    private function getGkmsCipher(mixed $payload): string
    {
        return base64_encode((string) gzcompress(serialize([0 => self::WRAPPED, 1 => $payload])));
    }

    private function getAkvCipher(mixed $payload): string
    {
        return base64_encode((string) gzcompress(serialize([2 => $payload, 3 => 'name', 4 => 'version'])));
    }

    private function getKmsReply(string $key): string
    {
        return (string) json_encode([
            'KeyId' => 'key',
            'Plaintext' => base64_encode($key),
            'CiphertextBlob' => base64_encode(self::WRAPPED),
        ]);
    }

    private function getKmsClient(int $status, string $body): KmsClient
    {
        $handler = HandlerStack::create(
            fn() => Create::promiseFor(
                new Response($status, ['Content-Type' => 'application/x-amz-json-1.1'], $body),
            ),
        );
        return new KmsClient([
            'region' => 'eu-central-1',
            'version' => '2014-11-01',
            'retries' => 0,
            'credentials' => ['key' => 'dummy', 'secret' => 'dummy'],
            'http_handler' => new GuzzleHandler(new GuzzleClient(['handler' => $handler])),
        ]);
    }

    private function getKmsWrapper(KmsClient $client): GenericKMSWrapper
    {
        return new GenericKMSWrapper(
            $client,
            new EncryptorOptions(stackId: 'stack', kmsKeyId: 'key', kmsRegion: 'region', backoffMaxTries: 1),
        );
    }

    private function getGkmsClient(int $status, string $body): KeyManagementServiceClient
    {
        $stack = HandlerStack::create(
            fn() => Create::promiseFor(new Response($status, ['Content-Type' => 'application/json'], $body)),
        );
        $handler = HttpHandlerFactory::build(new GuzzleClient(['handler' => $stack]));
        return new KeyManagementServiceClient([
            'credentials' => new InsecureCredentialsWrapper(),
            'transport' => 'rest',
            'disableRetries' => true,
            'transportConfig' => ['rest' => ['httpHandler' => [$handler, 'async']]],
        ]);
    }

    private function getGkmsWrapper(KeyManagementServiceClient $client): GenericGKMSWrapper
    {
        return new GenericGKMSWrapper(
            $client,
            new EncryptorOptions(
                stackId: 'stack',
                gkmsKeyId: 'projects/p/locations/global/keyRings/r/cryptoKeys/k',
                backoffMaxTries: 1,
            ),
        );
    }

    private function getFailingAkvClient(): Client
    {
        $this->setEnvironment('AZURE_TENANT_ID', 'tenant');
        $this->setEnvironment('AZURE_CLIENT_ID', 'client');
        $this->setEnvironment('AZURE_CLIENT_SECRET', self::CLIENT_SECRET);

        $factory = new class (new NullLogger()) extends GuzzleClientFactory {
            public function getClient(string $baseUrl, array $options = []): GuzzleClient
            {
                $handler = function (RequestInterface $request) {
                    if ($request->getUri()->getHost() === 'management.azure.com') {
                        return Create::promiseFor(new Response(200, [], (string) json_encode([[
                            'name' => 'AzureCloud',
                            'suffixes' => ['keyVaultDns' => '.vault.azure.net'],
                            'authentication' => ['loginEndpoint' => 'https://login.microsoftonline.com/'],
                        ]])));
                    }
                    return Create::promiseFor(new Response(401, [], '{"error":"invalid_client"}'));
                };
                if (isset($options['handler']) && $options['handler'] instanceof HandlerStack) {
                    $options['handler']->setHandler($handler);
                } else {
                    $options['handler'] = HandlerStack::create($handler);
                }
                return parent::getClient($baseUrl, $options);
            }
        };

        return new Client($factory, new AuthenticatorFactory(), 'https://test.vault.azure.net');
    }

    private function getAkvWrapper(Client $client): GenericAKVWrapper
    {
        $wrapper = $this->getMockBuilder(GenericAKVWrapper::class)
            ->setConstructorArgs([
                new EncryptorOptions(stackId: 'stack', akvUrl: 'https://test.vault.azure.net'),
            ])
            ->onlyMethods(['getClient'])
            ->getMock();
        $wrapper->method('getClient')->willReturn($client);
        return $wrapper;
    }

    private function setEnvironment(string $name, string $value): void
    {
        $this->environment[$name] ??= getenv($name);
        putenv("$name=$value");
    }

    private function createServiceAccountFile(): string
    {
        $privateKey = openssl_pkey_new(['private_key_bits' => 2048]);
        self::assertNotFalse($privateKey);
        openssl_pkey_export($privateKey, $pem);
        $file = (string) tempnam(sys_get_temp_dir(), 'service-account');
        $this->temporaryFiles[] = $file;
        file_put_contents($file, json_encode([
            'type' => 'service_account',
            'project_id' => 'project',
            'private_key_id' => 'id',
            'private_key' => $pem,
            'client_email' => 'test@project.iam.gserviceaccount.com',
            'client_id' => '1',
            'token_uri' => 'https://oauth2.googleapis.com/token',
        ]));
        return $file;
    }

    /**
     * @param list<class-string> $classes
     * @param array<int, true> $seen
     * @return list<string> class names of the instances reachable from the value
     */
    private function findInstances(mixed $value, array $classes, array &$seen): array
    {
        if (is_object($value)) {
            if ($value instanceof SensitiveParameterValue || isset($seen[spl_object_id($value)])) {
                return [];
            }
            $seen[spl_object_id($value)] = true;
            foreach ($classes as $class) {
                if ($value instanceof $class) {
                    return [get_class($value)];
                }
            }
            if ($value instanceof Closure) {
                $function = new ReflectionFunction($value);
                $value = [$function->getStaticVariables(), $function->getClosureThis()];
            } else {
                $value = (array) $value;
            }
        }
        $instances = [];
        if (is_array($value)) {
            foreach ($value as $item) {
                array_push($instances, ...$this->findInstances($item, $classes, $seen));
            }
        }
        return $instances;
    }

    private function catchException(callable $action): Throwable
    {
        try {
            $action();
        } catch (Throwable $e) {
            return $e;
        }
        self::fail('An exception was expected.');
    }

    private function catchWithStrictErrorHandler(callable $action): Throwable
    {
        set_error_handler(function (int $severity, string $message, string $file, int $line): never {
            throw new ErrorException($message, 0, $severity, $file, $line);
        });
        try {
            return $this->catchException($action);
        } finally {
            restore_error_handler();
        }
    }

    private function assertReplacement(?Throwable $e): void
    {
        self::assertNotNull($e);
        self::assertSame(RuntimeException::class, get_class($e));
        self::assertNull($e->getPrevious());
    }

    private function assertUnreachable(Throwable $e, string ...$secrets): void
    {
        $strings = $this->collectExceptionStrings($e);
        foreach ($secrets as $secret) {
            foreach ($strings as $where => $string) {
                self::assertFalse(str_contains($string, $secret), sprintf('Secret value found in %s.', $where));
            }
        }
    }

    private function assertNoKey(Throwable $e): void
    {
        foreach ($this->collectExceptionStrings($e) as $where => $string) {
            self::assertSame(0, preg_match(self::KEY_SHAPE, $string), sprintf('Key found in %s.', $where));
        }
    }

    /**
     * Everything readable from the exception chain: messages, string form and stack trace arguments.
     *
     * @return array<string, string>
     */
    private function collectExceptionStrings(Throwable $e): array
    {
        $strings = ['string form' => (string) $e];
        $seen = [];
        $depth = 0;
        for ($current = $e; $current !== null; $current = $current->getPrevious(), $depth++) {
            $strings["message of exception $depth"] = $current->getMessage();
            foreach ($current->getTrace() as $frame) {
                $class = $frame['class'] ?? '';
                if (str_starts_with($class, 'PHPUnit\\') || str_starts_with($class, __NAMESPACE__ . '\\')) {
                    continue;
                }
                $this->collectStrings(
                    $frame['args'] ?? [],
                    sprintf('exception %d, %s::%s', $depth, $class, $frame['function']),
                    $strings,
                    $seen,
                );
            }
        }
        return $strings;
    }

    /**
     * @param array<string, string> $strings
     * @param array<int, true> $seen
     */
    private function collectStrings(mixed $value, string $path, array &$strings, array &$seen): void
    {
        if (is_string($value)) {
            $strings[$path] = $value;
            return;
        }
        if (is_object($value)) {
            // Objects of the test runner hold the failures of other tests.
            if ($value instanceof SensitiveParameterValue || str_starts_with(get_class($value), 'PHPUnit\\')
                || isset($seen[spl_object_id($value)])
            ) {
                return;
            }
            $seen[spl_object_id($value)] = true;
            $value = $value instanceof Closure
                ? (new ReflectionFunction($value))->getStaticVariables()
                : (array) $value;
        }
        if (is_array($value)) {
            foreach ($value as $key => $item) {
                $this->collectStrings($item, "$path.$key", $strings, $seen);
            }
        }
    }
}
