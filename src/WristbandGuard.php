<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband;

use Illuminate\Auth\Events\Authenticated;
use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Support\Traits\Macroable;
use Ixbox\Wristband\Exception\AuthenticationException;
use Ixbox\Wristband\Exception\ConfigurationException;
use Ixbox\Wristband\Exception\TokenMissingException;
use Ixbox\Wristband\Identity;
use Ixbox\Wristband\Request\ProxyRequest;
use Ixbox\Wristband\Source\SourceInterface;
use Ixbox\LaravelWristband\Contracts\UserProvisioner;
use Ixbox\LaravelWristband\Events\IdentityRejected;
use Ixbox\LaravelWristband\Events\UserNotFound;
use Ixbox\LaravelWristband\Exceptions\EmailNotVerifiedException;
use Psr\Log\LoggerInterface;

/**
 * Stateless guard: every request is authenticated from the headers the edge
 * adds (the edge sends them on every request, so no session is needed).
 *
 * user() returns null when there is no credential, when the credential is
 * rejected, or when no application user matches. identity() tells these
 * cases apart.
 *
 * In mode "client" (machine-to-machine) no UserProvider is used: user()
 * returns a ClientUser built from the verified token.
 */
class WristbandGuard implements Guard
{
    public const MODE_USER = 'user';
    public const MODE_CLIENT = 'client';

    use GuardHelpers;
    use Macroable;

    private bool $resolved = false;

    private ?Identity $identity = null;

    private ?AuthenticationException $failure = null;

    private ?UserProvider $userProvider;

    public function __construct(
        private readonly string $name,
        private readonly SourceInterface $source,
        ?UserProvider $provider,
        private Request $request,
        private readonly ?Dispatcher $events = null,
        private readonly ?LoggerInterface $logger = null,
        private readonly string $logLevel = 'warning',
        private readonly string $identifierClaim = 'email',
        private readonly string $userColumn = 'email',
        private readonly bool $requireVerifiedEmail = true,
        private readonly ?UserProvisioner $provisioner = null,
        private readonly string $mode = self::MODE_USER,
    ) {
        if ($mode !== self::MODE_USER && $mode !== self::MODE_CLIENT) {
            throw new ConfigurationException('The guard mode must be "user" or "client".');
        }
        if ($mode === self::MODE_USER && $provider === null) {
            throw new ConfigurationException('The "' . $name . '" guard needs a user provider.');
        }
        // GuardHelpers types $provider as non-null; it is only set in mode "user".
        if ($provider !== null) {
            $this->provider = $provider;
        }
        $this->userProvider = $provider;
    }

    public function user(): ?Authenticatable
    {
        if ($this->user !== null || $this->resolved) {
            return $this->user;
        }
        $this->resolved = true;

        $identity = $this->identity();
        if ($identity === null) {
            return null;
        }

        $user = $this->findUser($identity);
        if ($user === null) {
            $this->events?->dispatch(new UserNotFound($this->name, $identity));

            return null;
        }

        $this->user = $user;
        $this->events?->dispatch(new Authenticated($this->name, $user));

        return $user;
    }

    /**
     * The verified identity from the edge, even when no application user
     * matches it. null when no credential was sent or it was rejected.
     */
    public function identity(): ?Identity
    {
        if ($this->identity !== null || $this->failure !== null) {
            return $this->identity;
        }

        try {
            $identity = $this->source->authenticate(ProxyRequest::fromHttpFoundation($this->request));
            $this->assertEmailVerified($identity);
            $this->identity = $identity;
        } catch (TokenMissingException $e) {
            $this->failure = $e;
        } catch (AuthenticationException $e) {
            $this->failure = $e;
            $this->logger?->log($this->logLevel, 'wristband: credential rejected', [
                'guard' => $this->name,
                'type' => (new \ReflectionClass($e))->getShortName(),
                'reason' => $e->reason(),
                'message' => $e->getMessage(),
            ]);
            $this->events?->dispatch(new IdentityRejected($this->name, $e));
        }

        return $this->identity;
    }

    /** Why identity() is null: TokenMissingException when nothing was sent, another subclass when rejected. */
    public function failure(): ?AuthenticationException
    {
        $this->identity();

        return $this->failure;
    }

    /**
     * Credentials come from the edge only; there is nothing to validate.
     *
     * @param array<string, mixed> $credentials
     */
    public function validate(array $credentials = []): bool
    {
        return false;
    }

    public function setUser(Authenticatable $user): static
    {
        $this->user = $user;
        $this->resolved = true;

        return $this;
    }

    public function forgetUser(): static
    {
        $this->user = null;
        $this->resolved = true;

        return $this;
    }

    /** Called by the container when the request is rebound (Octane, tests). */
    public function setRequest(Request $request): static
    {
        $this->request = $request;
        $this->user = null;
        $this->resolved = false;
        $this->identity = null;
        $this->failure = null;

        return $this;
    }

    public function getRequest(): Request
    {
        return $this->request;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function mode(): string
    {
        return $this->mode;
    }

    private function findUser(Identity $identity): ?Authenticatable
    {
        if ($this->mode === self::MODE_CLIENT) {
            return new ClientUser($identity);
        }
        if ($this->userProvider === null) {
            return null;
        }

        $value = match ($this->identifierClaim) {
            'email' => $identity->email(),
            'sub' => $identity->sub(),
            'username' => $identity->username(),
            default => $identity->claim($this->identifierClaim),
        };
        if (!is_string($value) || $value === '') {
            return null;
        }

        $user = $this->userProvider->retrieveByCredentials([$this->userColumn => $value]);
        if ($user === null && $this->provisioner !== null) {
            $user = $this->provisioner->provision($identity, $this->userProvider);
        }

        return $user;
    }

    private function assertEmailVerified(Identity $identity): void
    {
        if ($this->mode === self::MODE_USER && $this->requireVerifiedEmail && $this->identifierClaim === 'email' && $identity->emailVerified() === false) {
            throw new EmailNotVerifiedException('email_not_verified', 'The identity provider reports the email address as unverified.');
        }
    }
}
