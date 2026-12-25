package dev.nithish.privacyvault.common;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class ClientIpTest {

    @Test
    void ipv4KeepsOnlyTheSlash24() {
        assertThat(ClientIp.truncate("203.0.113.77")).isEqualTo("203.0.113.0");
        assertThat(ClientIp.truncate("10.1.2.3")).isEqualTo("10.1.2.0");
    }

    @Test
    void ipv6KeepsOnlyTheSlash48() {
        assertThat(ClientIp.truncate("2001:db8:abcd:12:3456:789a:bcde:f012")).isEqualTo("2001:db8:abcd::");
        assertThat(ClientIp.truncate("::1")).isEqualTo("0:0:0::");
        assertThat(ClientIp.truncate("fe80::1%lo0")).isEqualTo("unknown"); // zone ids are not accepted
    }

    @Test
    void anythingThatIsNotALiteralAddressIsUnknownAndNeverResolved() {
        assertThat(ClientIp.truncate(null)).isEqualTo("unknown");
        assertThat(ClientIp.truncate("example.com")).isEqualTo("unknown"); // would be a DNS lookup
        assertThat(ClientIp.truncate("1.2.3.4\n{\"fake\":1}")).isEqualTo("unknown"); // log injection attempt
    }
}
