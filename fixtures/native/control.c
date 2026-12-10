#ifndef BUILD_VARIANT
#define BUILD_VARIANT 1
#endif

// The three sampled functions are ordinary position-independent code. The
// dispatch table below forces a loader-applied absolute relocation into the
// executable page, so the runtime bytes of that page legitimately differ from
// the ELF file for this build and load.
__attribute__((noinline)) unsigned rig_fuse(unsigned reading) {
    unsigned residue = reading ^ (19u * BUILD_VARIANT);
    return (residue * 33u + reading) % 2071u;
}

__attribute__((noinline)) unsigned rig_trim(unsigned reading) {
    return ((reading * 13u) ^ (5u + BUILD_VARIANT)) % 1171u;
}

__attribute__((noinline)) unsigned rig_cycle(unsigned reading) {
    return (rig_fuse(reading) + rig_trim(reading)) % 1409u;
}

static unsigned rig_bias(unsigned reading) {
    return (reading ^ (7u * BUILD_VARIANT)) % 1013u;
}

__attribute__((used, section(".text")))
static unsigned (*const rig_dispatch[2])(unsigned) = { rig_bias, rig_bias };

unsigned rig_dispatch_call(unsigned reading) {
    return rig_dispatch[reading & 1u](7u);
}
