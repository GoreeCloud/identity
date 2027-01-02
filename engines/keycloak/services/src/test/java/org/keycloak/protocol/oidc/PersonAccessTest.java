// SPDX-License-Identifier: Apache-2.0
package org.keycloak.protocol.oidc;

import java.lang.reflect.Proxy;
import java.util.function.BiFunction;
import org.junit.jupiter.api.Test;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import static org.junit.jupiter.api.Assertions.*;

class PersonAccessTest {
    private static <T> T stub(Class<T> type, BiFunction<String, Object[], Object> answer) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (proxy, method, args) -> answer.apply(method.getName(), args)));
    }

    private ClientModel app(String policy, RoleModel role) {
        return stub(ClientModel.class, (method, args) -> switch (method) {
            case "getAttribute" -> { assertEquals("goreecloud.person-access", args[0]); yield policy; }
            case "getRole" -> { assertEquals("identityUse", args[0]); yield role; }
            default -> throw new AssertionError(method);
        });
    }

    @Test void explicitGrantsAreLocalAndRevocable() {
        RoleModel mine = stub(RoleModel.class, (m, a) -> null);
        RoleModel other = stub(RoleModel.class, (m, a) -> null);
        boolean[] granted = {false};
        UserModel person = stub(UserModel.class, (m, a) -> {
            assertEquals("hasDirectRole", m);
            return granted[0] && a[0] == mine;
        });
        ClientModel target = app("explicit-v1", mine);
        assertTrue(PersonAccess.allowed(app(null, null), person));
        assertFalse(PersonAccess.allowed(target, person));
        granted[0] = true;
        assertTrue(PersonAccess.allowed(target, person));
        assertFalse(PersonAccess.allowed(app("explicit-v1", other), person));
        assertFalse(PersonAccess.allowed(app("explicit-v1", null), person));
        assertFalse(PersonAccess.allowed(app("unknown", mine), person));
        assertFalse(PersonAccess.allowed(target, null));
        granted[0] = false;
        assertFalse(PersonAccess.allowed(target, person));
    }
}
