package engine

import (
	"strings"
	"testing"
)

const generatedSecret = "Q7mR2vZ9pL4nX8cK1dF6"

func TestSecretSubrulesValueSpans(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaWN0aW9uYWwifQ.c2lnbmF0dXJl"
	pem := "-----BEGIN PRIVATE KEY-----\nUXdtUjJ2WjlwTDRuWDhjSzFkRjY=\n-----END PRIVATE KEY-----"
	for _, tt := range []struct{ rule, text, value string }{
		{"aliyun_access_key", "LTAI" + generatedSecret, "LTAI" + generatedSecret},
		{"tencent_access_key", "AKID" + generatedSecret, "AKID" + generatedSecret},
		{"gitlab_token", "glpat-" + generatedSecret, "glpat-" + generatedSecret},
		{"vendor_token", "sk-proj-" + generatedSecret, "sk-proj-" + generatedSecret},
		{"huawei_ak", `{"huawei_ak":"Q7MR2VZ9PL4NX8CK1DF6"}`, "Q7MR2VZ9PL4NX8CK1DF6"},
		{"huawei_ak", "hw_access_key=Q7MR2VZ9PL4NX8CK1DF6", "Q7MR2VZ9PL4NX8CK1DF6"},
		{"huawei_ak", "access_key_id=Q7MR2VZ9PL4NX8CK1DF6", "Q7MR2VZ9PL4NX8CK1DF6"},
		{"app_secret", `"appsecret":"` + generatedSecret + `"`, generatedSecret},
		{"app_secret", "app_secret=" + generatedSecret, generatedSecret},
		{"app_secret", "'client_secret' = '" + generatedSecret + "'", generatedSecret},
		{"app_secret_prose", "飞书应用密钥是 " + generatedSecret, generatedSecret},
		{"app_secret_prose", "钉钉密钥 " + generatedSecret, generatedSecret},
		{"jwt", jwt, jwt},
		{"jwt", jwt + ".", jwt},
		{"pem_private_key", pem, pem},
		{"env_secret", "export DB_PASSWORD='" + generatedSecret + "'", generatedSecret},
		{"env_secret", "SERVICE_SECRET=" + generatedSecret, generatedSecret},
		{"env_secret", "SERVICE_TOKEN=" + generatedSecret, generatedSecret},
		{"env_secret", "SERVICE_KEY=" + generatedSecret, generatedSecret},
		{"env_secret", `"SERVICE_KEY"="` + generatedSecret + `"`, generatedSecret},
		{"cookie_session", "sessionid=" + generatedSecret + "; Path=/", generatedSecret},
		{"cookie_session", "JSESSIONID=" + generatedSecret, generatedSecret},
		{"bearer", "Authorization: Bearer " + generatedSecret, generatedSecret},
		{"key_assignment", "api_key=" + generatedSecret, generatedSecret},
	} {
		t.Run(tt.rule+tt.text[:min(12, len(tt.text))], func(t *testing.T) {
			found := false
			for _, f := range candidates(t, tt.text, "common_secret") {
				if f.Rule == tt.rule {
					found = true
					if got := tt.text[f.Start:f.End]; got != tt.value {
						t.Errorf("%q != %q", got, tt.value)
					}
				}
			}
			if !found {
				t.Errorf("no %s in %q", tt.rule, tt.text)
			}
		})
	}
	for _, scheme := range []string{"http", "https", "postgres", "postgresql", "mysql", "redis", "amqp", "mongodb", "ftp", "ssh"} {
		text := scheme + "://:" + generatedSecret + "@db.example.com/x"
		found := false
		for _, f := range candidates(t, text, "common_secret") {
			if f.Rule == "url_password" {
				found = true
				if text[f.Start:f.End] != generatedSecret {
					t.Fatal(f)
				}
			}
		}
		if !found {
			t.Fatal(text)
		}
	}
	for _, key := range []string{"sessionid", "JSESSIONID", "session", "access_token", "token", "auth", "sid"} {
		text := key + "=" + generatedSecret
		found := false
		for _, f := range candidates(t, text, "common_secret") {
			found = found || f.Rule == "cookie_session"
		}
		if !found {
			t.Fatal(key)
		}
	}
}
func TestSecretExamplesReferencesAndBoundaries(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaWN0aW9uYWwifQ.c2lnbmF0dXJl"
	for _, s := range []string{
		"Q7MR2VZ9PL4NX8CK1DF6", "APP_KEY=your_api_key_here", "token=fake_token_for_ci_42",
		"appsecret=your_api_key_here", "飞书密钥 fake_token_for_ci_42", "huawei_ak=FAKE1234567890123456",
		"api_key=process.env.API_KEY", "secret=settings.SECRET_KEY_2024", "password=config.database.password1", "token=load_token_v2(path)",
		"api_key=${API_KEY}", "token=prefix_1234567890${SUFFIX}", "token=short-value", "max_tokens=12345678901234",
		"X" + jwt, jwt + ".fourth", jwt + ".fourth.extra",
		"-----BEGIN PUBLIC KEY-----\nUXdtUjJ2WjlwTDRuWDhjSzFkRjY=\n-----END PUBLIC KEY-----",
		"-----BEGIN CERTIFICATE-----\nUXdtUjJ2WjlwTDRuWDhjSzFkRjY=\n-----END CERTIFICATE-----",
		"-----BEGIN RSA PRIVATE KEY-----\nUXdtUjJ2WjlwTDRuWDhjSzFkRjY=\n-----END EC PRIVATE KEY-----",
		"redis://:your_api_key_here@db.example.com", "LTAIyour_api_key_here01234", "glpat-fake_token_for_ci_42xx",
	} {
		for _, f := range candidates(t, s, "common_secret") {
			t.Errorf("false positive %q: %+v", s, f)
		}
	}
	if !plausibleGenericSecret(generatedSecret) || plausibleGenericSecret(strings.Repeat("a", 20)+"1") {
		t.Fatal("plausibility")
	}
}
