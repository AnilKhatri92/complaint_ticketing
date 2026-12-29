package com.complaintticketing.security;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
class LoginService {

    private final AccountRepository accounts;
    private final PasswordEncoder passwords;
    private final RefreshTokenService refreshTokens;
    private final SecurityProperties properties;
    private final TransactionTemplate transactions;
    private final String dummyHash;

    LoginService(AccountRepository accounts, PasswordEncoder passwords, RefreshTokenService refreshTokens,
                 SecurityProperties properties, TransactionTemplate transactions) {
        this.accounts = accounts;
        this.passwords = passwords;
        this.refreshTokens = refreshTokens;
        this.properties = properties;
        this.transactions = transactions;
        this.dummyHash = passwords.encode(java.util.UUID.randomUUID().toString());
        if (properties.loginLockDuration().isNegative() || properties.loginLockDuration().isZero()) {
            throw new IllegalArgumentException("Login lock duration must be positive");
        }
    }

    RefreshTokenService.Session login(String email, String password) {
        Optional<AccountRepository.Account> snapshot = accounts.findByEmail(email);
        String passwordHash = snapshot.map(AccountRepository.Account::passwordHash).orElse(dummyHash);
        // BCrypt works on at most 72 bytes. Never allow silent truncation.
        boolean passwordMatches = password.getBytes(StandardCharsets.UTF_8).length <= 72
                && passwords.matches(password, passwordHash);
        // Hash outside the transaction to avoid holding a connection or row lock during BCrypt.
        return snapshot.map(account -> transactions.execute(status -> accounts.lock(account.id())
                .map(locked -> completeLogin(locked, passwordHash, passwordMatches)).orElse(null)))
                .orElse(null);
    }

    private RefreshTokenService.Session completeLogin(AccountRepository.Account account,
                                                       String checkedHash, boolean passwordMatches) {
        Instant now = Instant.now();
        if (!account.enabled() || account.isLocked(now) || !account.passwordHash().equals(checkedHash)) {
            return null;
        }
        if (!passwordMatches) {
            int failures = account.lockedUntil() == null ? account.failedLoginAttempts() + 1 : 1;
            Instant lockedUntil = failures >= properties.loginFailureLimit()
                    ? now.plus(properties.loginLockDuration()) : null;
            accounts.saveLoginState(account.id(), failures, lockedUntil);
            return null;
        }

        if (account.failedLoginAttempts() > 0 || account.lockedUntil() != null) {
            accounts.saveLoginState(account.id(), 0, null);
        }
        return refreshTokens.create(account.id());
    }
}
