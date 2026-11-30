package example;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class JavaConsumerTest {
    @Test
    void javaConsumerCompilesAndRuns() throws Exception {
        assertTrue(JavaConsumer.runDemo().startsWith("hello from Java / "));
    }
}
