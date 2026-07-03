#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>

#ifndef __NR_xorcrypt
#define __NR_xorcrypt 463
#endif

static long xorcrypt(const void *src, void *dst, unsigned long len,
		     const void *key, unsigned long keylen)
{
	return syscall(__NR_xorcrypt, src, dst, len, key, keylen);
}

static void imprime_hex(const char *rotulo, const unsigned char *b, unsigned long n)
{
	unsigned long i;

	printf("%s", rotulo);
	for (i = 0; i < n; i++)
		printf("%02x", b[i]);
	printf("\n");
}


// ida e volta: cifra e decifra e recebe a mesma coisa
static int teste_ida_e_volta(void)
{
	const char *msg = "Ataque ao amanhecer! Encontro na taberna! Cuidado com os goblins >-<";
	const char *chave = "SEGREDO";
	unsigned long len = strlen(msg), tam_chave = strlen(chave);
	unsigned char cifra[256], original[256];

	printf("teste 1: ida e volta (involucao)\n");
	if (xorcrypt(msg, cifra, len, chave, tam_chave) != 0) {
		printf("falha ao cifrar: errno=%d\n", errno);
		return 1;
	}
	if (xorcrypt(cifra, original, len, chave, tam_chave) != 0) {
		printf("falha ao decifrar: errno=%d\n", errno);
		return 1;
	}
	original[len] = '\0';
	printf("texto original  : %s\n", msg);
	imprime_hex("texto cifrado: ", cifra, len);
	printf("decifrado    : %s\n", (char *)original);

	if (memcmp(msg, original, len) == 0) {
		printf("OK: a mesma syscall decifrou\n\n");
		return 0;
	}
	printf("FALHOU\n\n");
	return 1;
}


// ataque de texto original conhecido: chave = original XOR cifra
static int texto_og_conhecido(void)
{
	const char *chave = "LINUX";		// atacante n sabe
	const char *conhecido = "ola mundo, isto e um teste";
	unsigned long tam_chave = strlen(chave), len = strlen(conhecido);
	unsigned char cifra[256], recuperada[64];
	unsigned long i;

	printf("teste 2: ataque de texto original conhecido\n");
	if (xorcrypt(conhecido, cifra, len, chave, tam_chave) != 0) {
		printf("falha ao cifrar: errno=%d\n", errno);
		return 1;
	}
	// hacker conhece um texto original e sua cifra -> recupera a chave
	for (i = 0; i < tam_chave && i < len; i++)
		recuperada[i] = (unsigned char)conhecido[i] ^ cifra[i];
	recuperada[tam_chave] = '\0';
	printf("chave recuperada: \"%s\"\n", (char *)recuperada);

	if (memcmp(recuperada, chave, tam_chave) == 0) {
		printf("OK: chave inteira recuperada de uma unica mensagem conhecida\n\n");
		return 0;
	}
	printf("FALHOU\n\n");
	return 1;
}


// reuso de chave: c1 XOR c2 == m1 XOR m2
static int twotimepad(void)
{
	const char *chave = "chave-reusada";
	const char *m1 = "pssst! o rato roeu a roupa do rei!!!";
	const char *m2 = "omg tres tigres tristes.. aff... :(";
	unsigned long tam_chave = strlen(chave);
	unsigned long len = strlen(m1) < strlen(m2) ? strlen(m1) : strlen(m2);
	unsigned char c1[256], c2[256], x[256], palpite[256];
	int vazou = 1;
	unsigned long i;

	printf("teste 3: reuso de chave (two-time pad)\n");
	xorcrypt(m1, c1, strlen(m1), chave, tam_chave);
	xorcrypt(m2, c2, strlen(m2), chave, tam_chave);

	// o hackerdivo faz XOR das duas cifras: a chave se cancela
	for (i = 0; i < len; i++) {
		x[i] = c1[i] ^ c2[i];
		if (x[i] != ((unsigned char)m1[i] ^ (unsigned char)m2[i]))
			vazou = 0;
	}
	// conhecendo m1, o atacante recupera m2 de graca
	for (i = 0; i < len; i++)
		palpite[i] = x[i] ^ (unsigned char)m1[i];
	palpite[len] = '\0';

	printf("c1 XOR c2 == m1 XOR m2 ? %s\n",
	       vazou ? "sim (a chave se cancelou)" : "nao");
	printf("m2 recuperada (conhecendo m1): %s\n", (char *)palpite);

	if (vazou && memcmp(palpite, m2, len) == 0) {
		printf("OK: o reuso vaza a estrutura do texto original\n\n");
		return 0;
	}
	printf("FALHOU\n\n");
	return 1;
}

int main(void)
{
	int falhas = 0;
	unsigned char ent[4] = { 't', 'e', 's', 't' }, sai[4];

	printf("teste da cifra XOR: xorcrypt=%d\n\n", __NR_xorcrypt);

	// chave vazia deve ser rejeitada
	printf("keylen 0 -> EINVAL\n");
	if (xorcrypt(ent, sai, sizeof(ent), ent, 0) != 0 && errno == EINVAL) {
		printf("OK: chave vazia rejeitada\n\n");
	} else {
		printf("FALHOU\n\n");
		falhas++;
	}

	falhas += teste_ida_e_volta();
	falhas += texto_og_conhecido();
	falhas += twotimepad();

	printf("-.*- %s -*.-\n",
	       falhas ? "ALGUNS TESTES FALHARAM" : "TODOS OS TESTES PASSARAM");
	return falhas ? 1 : 0;
}