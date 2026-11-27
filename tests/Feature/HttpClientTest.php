<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband\Tests\Feature;

use Illuminate\Support\Facades\Auth;
use Ixbox\Wristband\Exception\ConfigurationException;
use Ixbox\Wristband\Http\HttpClientInterface;
use Ixbox\Wristband\Http\HttpResponse;
use Ixbox\Wristband\Testing\AlbTokenFactory;
use Ixbox\LaravelWristband\Tests\Fixtures\User;
use Ixbox\LaravelWristband\Tests\TestCase;

final class HttpClientTest extends TestCase
{
    public function testPublicKeysAreFetchedThroughTheBoundHttpClient(): void
    {
        $alb = new AlbTokenFactory();
        $client = new class ($alb) implements HttpClientInterface {
            /** @var list<string> */
            public array $fetched = [];

            public function __construct(private readonly AlbTokenFactory $alb)
            {
            }

            public function get(string $url, float $timeoutSeconds, int $maxBytes): HttpResponse
            {
                $this->fetched[] = $url;

                return new HttpResponse(200, $this->alb->publicKeyPem());
            }
        };
        app()->instance(HttpClientInterface::class, $client);
        config([
            'wristband.alb.signer_arns' => [$alb->signer()],
            'wristband.alb.public_key_url' => 'https://keys.example.test/{kid}',
        ]);
        User::create(['email' => 'taro@example.com']);

        $this->withHeader('x-amzn-oidc-data', $alb->issue(['email' => 'taro@example.com']))
            ->getJson('/whoami')
            ->assertJson(['user' => 'taro@example.com']);

        self::assertSame(['https://keys.example.test/' . $alb->kid()], $client->fetched);
    }

    public function testCaFileIsValidated(): void
    {
        config(['wristband.http_ca_file' => __DIR__ . '/does-not-exist.pem']);

        $this->expectException(ConfigurationException::class);
        Auth::guard('edge');
    }
}
