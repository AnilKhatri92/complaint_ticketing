package com.complaintticketing.ai;

import java.net.http.HttpClient;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.springframework.ai.ollama.api.OllamaApi;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(AiProperties.class)
class AiConfiguration {

    @Bean(destroyMethod = "shutdownNow")
    ExecutorService aiCallExecutor() {
        return Executors.newVirtualThreadPerTaskExecutor();
    }

    @Bean
    OllamaApi ollamaApi(AiProperties properties, @Value("${spring.ai.ollama.base-url}") String baseUrl) {
        var client = HttpClient.newBuilder().connectTimeout(properties.attemptTimeout()).build();
        var factory = new JdkClientHttpRequestFactory(client);
        factory.setReadTimeout(properties.attemptTimeout());
        var restClient = RestClient.builder().requestFactory(factory)
                .defaultStatusHandler(HttpStatusCode::isError, (request, response) -> {
                    // Keep the status for retry classification, never the provider's response body.
                    throw new RestClientResponseException("Ollama request failed", response.getStatusCode(),
                            "", null, null, null);
                });
        return OllamaApi.builder().baseUrl(baseUrl).restClientBuilder(restClient).build();
    }
}
