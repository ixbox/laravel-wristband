<?php

declare(strict_types=1);

namespace Ixbox\LaravelWristband;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Support\Arrayable;
use Ixbox\Wristband\Identity;

/**
 * The authenticated party in a guard with mode "client": an OAuth client
 * (machine-to-machine), not an application user. Nothing is loaded from a
 * UserProvider; everything comes from the verified token.
 *
 * @implements Arrayable<string, mixed>
 */
final class ClientUser implements Authenticatable, Arrayable, \JsonSerializable
{
    public function __construct(
        private readonly Identity $identity,
    ) {
    }

    public function identity(): Identity
    {
        return $this->identity;
    }

    /** client_id (or azp / cid); the subject when the token names no client. */
    public function clientId(): string
    {
        return $this->identity->clientId() ?? $this->identity->sub();
    }

    /** @return list<string> */
    public function scopes(): array
    {
        return $this->identity->scopes();
    }

    public function hasScope(string $scope): bool
    {
        return $this->identity->hasScope($scope);
    }

    public function getAuthIdentifierName(): string
    {
        return 'client_id';
    }

    public function getAuthIdentifier(): string
    {
        return $this->clientId();
    }

    public function getAuthPasswordName(): string
    {
        return 'password';
    }

    public function getAuthPassword(): string
    {
        return '';
    }

    public function getRememberToken(): ?string
    {
        return null;
    }

    /** @param string $value */
    public function setRememberToken($value): void
    {
    }

    public function getRememberTokenName(): string
    {
        return '';
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'client_id' => $this->clientId(),
            'sub' => $this->identity->sub(),
            'scopes' => $this->scopes(),
        ];
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
