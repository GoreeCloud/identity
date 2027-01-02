// SPDX-License-Identifier: Apache-2.0
package org.keycloak.protocol.oidc;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BiFunction;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.keycloak.common.util.Time;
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
            case "getClientId" -> "an-app";
            case "getRole" -> { assertEquals("identityUse", args[0]); yield role; }
            default -> throw new AssertionError(method);
        });
    }

    @Test void explicitGrantsAreLocalAndRevocable() {
        RoleModel mine = stub(RoleModel.class, (m, a) -> null);
        RoleModel other = stub(RoleModel.class, (m, a) -> null);
        boolean[] granted = {false};
        UserModel person = stub(UserModel.class, (m, a) -> {
            if (m.equals("getAttributeStream")) return Stream.empty();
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

    @Test void anEndCountsForOneClientAndOnlyTakesAway() {
        RoleModel mine = stub(RoleModel.class, (m, a) -> null);
        boolean[] granted = {true};
        List<String> ends = new ArrayList<>();
        UserModel person = stub(UserModel.class, (m, a) -> switch (m) {
            case "getAttributeStream" -> { assertEquals("access-ends", a[0]); yield ends.stream(); }
            case "hasDirectRole" -> granted[0] && a[0] == mine;
            default -> throw new AssertionError(m);
        });
        ClientModel target = app("explicit-v1", mine), open = app(null, null);
        long now = Time.currentTime();
        ends.add("another-app 1 1");
        ends.add("an-app-too 1 1");
        assertTrue(PersonAccess.allowed(target, person));
        ends.add("an-app " + (now + 60) + " " + now);
        assertTrue(PersonAccess.allowed(target, person));
        assertFalse(PersonAccess.over(target, person));
        granted[0] = false;
        assertFalse(PersonAccess.allowed(target, person), "an end gives nothing");
        granted[0] = true;
        // The earliest end counts, and what cannot be read has ended.
        for (String entry : List.of("an-app " + now + " 1", "an-app 1", "an-app ", "an-app soon", "an-app -5 1", "an-app 99999999999999999999 1")) {
            ends.add(entry);
            assertFalse(PersonAccess.allowed(target, person), entry);
            assertFalse(PersonAccess.allowed(open, person), "also for an app that decides by itself: " + entry);
            assertTrue(PersonAccess.over(target, person), entry);
            ends.remove(entry);
        }
        assertTrue(PersonAccess.allowed(open, person));
    }
}
