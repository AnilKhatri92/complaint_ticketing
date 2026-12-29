package com.complaintticketing.security;

import java.util.List;
import java.util.UUID;
import org.springframework.security.core.AuthenticatedPrincipal;

public record Identity(UUID id, String email, String displayName, UUID departmentId, List<String> roles)
        implements AuthenticatedPrincipal {

    @Override
    public String getName() {
        return id.toString();
    }
}
