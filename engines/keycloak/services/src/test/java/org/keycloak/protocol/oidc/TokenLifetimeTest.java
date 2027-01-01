package org.keycloak.protocol.oidc;

import java.lang.reflect.Proxy;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.keycloak.common.util.Time;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserSessionModel;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class TokenLifetimeTest {
    private static <T> T model(Class<T> type, Map<String, Object> values) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (obj, method, args) -> {
            String name = method.getName();
            if (values.containsKey(name)) {
                return values.get(name);
            }
            if (method.getReturnType() == boolean.class) return false;
            if (method.getReturnType() == int.class) return 0;
            if (method.getReturnType() == String.class) return null;
            throw new AssertionError("Unexpected model call: " + name);
        }));
    }

    private long expiration(long issuedAt, String lifetime, int sessionStart, int sessionLifespan, boolean offline) {
        RealmModel realm = model(RealmModel.class, Map.of(
            "getAccessTokenLifespan", 300, "getSsoSessionMaxLifespan", sessionLifespan));
        ClientModel client = ClientModel.class.cast(Proxy.newProxyInstance(ClientModel.class.getClassLoader(),
            new Class<?>[] {ClientModel.class}, (obj, method, args) -> {
                if (method.getName().equals("getAttribute")) {
                    return OIDCConfigAttributes.ACCESS_TOKEN_LIFESPAN.equals(args[0]) ? lifetime : null;
                }
                throw new AssertionError("Unexpected client call: " + method.getName());
            }));
        UserSessionModel user = model(UserSessionModel.class, Map.of(
            "getStarted", sessionStart, "getPersistenceState", UserSessionModel.SessionPersistenceState.PERSISTENT));
        AuthenticatedClientSessionModel session = model(AuthenticatedClientSessionModel.class,
            Map.of("getStarted", sessionStart));
        return TokenManager.getTokenExpiration(realm, client, user, session, offline, issuedAt);
    }

    @Test
    void finiteLifetimeUsesIssuedAtEvenWhenClockAdvances() {
        long issuedAt = Time.currentTimeSeconds() - 1;
        int start = (int) issuedAt - 60;
        assertEquals(issuedAt + 300, expiration(issuedAt, null, start, 3600, false));
        assertEquals(issuedAt + 120, expiration(issuedAt, "120", start, 3600, false));
        assertEquals(issuedAt + 300, expiration(issuedAt, "300", start, 3600, true));
    }

    @Test
    void sessionLimitAndSessionBoundModeRemainIntact() {
        long issuedAt = Time.currentTimeSeconds() - 1;
        int start = (int) issuedAt - 60;
        assertEquals(issuedAt + 30, expiration(issuedAt, "300", start, 90, false));
        assertEquals(issuedAt + 3540, expiration(issuedAt, "-1", start, 3600, false));
    }

    @Test
    void backwardClockCannotExtendThePreviousBound() {
        long issuedAt = Time.currentTimeSeconds() + 60;
        long result = expiration(issuedAt, "300", (int) issuedAt - 120, 3600, true);
        assertTrue(result <= Time.currentTimeSeconds() + 300);
        assertTrue(result <= issuedAt + 300);
    }
}
