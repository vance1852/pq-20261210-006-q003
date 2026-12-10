#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef unsigned (*bench_function)(unsigned);

static uintptr_t observed_start, observed_end, observed_offset;
static int found_mapping;

static int print_mapping(uintptr_t pc) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) return 0;
    char *line = NULL;
    size_t size = 0;
    while (getline(&line, &size, maps) != -1) {
        uintptr_t start, end, offset;
        char perms[5];
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNxPTR,
                   &start, &end, perms, &offset) != 4) continue;
        if (pc < start || pc >= end || perms[2] != 'x') continue;
        observed_start = start;
        observed_end = end;
        observed_offset = offset;
        found_mapping = 1;
        break;
    }
    free(line);
    fclose(maps);
    return found_mapping;
}

static void print_pages(void) {
    printf(",\"pages\":[");
    int first = 1;
    for (uintptr_t address = observed_start; address < observed_end; address += 4096) {
        if (!first) printf(",");
        first = 0;
        printf("\"");
        const unsigned char *bytes = (const unsigned char *)address;
        for (int index = 0; index < 4096; index++) printf("%02x", bytes[index]);
        printf("\"");
    }
    printf("]");
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "%s\n", dlerror());
        return 3;
    }
    bench_function fuse = (bench_function)dlsym(handle, "rig_fuse");
    bench_function trim = (bench_function)dlsym(handle, "rig_trim");
    bench_function cycle = (bench_function)dlsym(handle, "rig_cycle");
    if (!fuse || !trim || !cycle) {
        dlclose(handle);
        return 4;
    }
    if (!print_mapping((uintptr_t)cycle)) {
        dlclose(handle);
        return 5;
    }
    printf("{\"mapping\":{\"start\":\"0x%" PRIxPTR "\",\"end\":\"0x%" PRIxPTR
           "\",\"offset\":\"0x%" PRIxPTR "\"}",
           observed_start, observed_end, observed_offset);
    print_pages();
    printf(",\"fuse\":\"0x%" PRIxPTR "\",\"trim\":\"0x%" PRIxPTR
           "\",\"cycle\":\"0x%" PRIxPTR "\",\"reading\":%u}\n",
           (uintptr_t)fuse, (uintptr_t)trim, (uintptr_t)cycle, cycle(217u));
    return dlclose(handle) == 0 ? 0 : 6;
}
