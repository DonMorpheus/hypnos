#pragma once
#include <stdint.h>

struct cg_event {
	uint32_t pid;
	uint32_t uid;
	char comm[16];
};
