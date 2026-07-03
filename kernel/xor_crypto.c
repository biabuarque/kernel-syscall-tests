#include <linux/syscalls.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

SYSCALL_DEFINE5(xorcrypt, void __user *, src, void __user *, dst,
		unsigned long, len, void __user *, key, unsigned long, keylen)
{
	unsigned char *buf, *kbuf;
	unsigned long i;

	if (keylen == 0)
		return -EINVAL; // chave vazia

	buf = kmalloc(len, GFP_KERNEL); // buffer temporario
	if (!buf)
		return -ENOMEM;

	kbuf = kmalloc(keylen, GFP_KERNEL); // buffer temporario p chave
	if (!kbuf) {
		kfree(buf);
		return -ENOMEM;
	}

	if (copy_from_user(buf, src, len) || copy_from_user(kbuf, key, keylen)) { // pega a msg e a chave
		kfree(buf);
		kfree(kbuf);
		return -EFAULT;
	}

	for (i = 0; i < len; i++) // faz xor
		buf[i] ^= kbuf[i % keylen];

	if (copy_to_user(dst, buf, len)) { // devolve
		kfree(buf);
		kfree(kbuf);
		return -EFAULT;
	}

	kfree(buf);
	kfree(kbuf);
	return 0;
}