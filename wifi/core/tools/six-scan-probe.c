// SPDX-License-Identifier: ISC
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <stdlib.h>
#include "../src/MtkUserApi.h"

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s primary-channel\n", argv[0]);
        return 2;
    }
    const unsigned channel = (unsigned)strtoul(argv[1], NULL, 0);
    if (!channel || channel > 233) return 2;
    const uint64_t args[] = {
        MTK_TUNE_SIX_SCAN,
        ((uint64_t)'U' << 16) | ((uint64_t)'S' << 8) | channel,
    };
    io_service_t service = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("MtkWlan"));
    if (!service) {
        fprintf(stderr, "MtkWlan was not found\n");
        return 1;
    }
    io_connect_t connection = IO_OBJECT_NULL;
    kern_return_t rc = IOServiceOpen(service, mach_task_self(), 0, &connection);
    IOObjectRelease(service);
    if (rc == KERN_SUCCESS) {
        rc = IOConnectCallScalarMethod(connection, kMtkUcProbe, args, 2, NULL, NULL);
        IOServiceClose(connection);
    }
    if (rc != KERN_SUCCESS) fprintf(stderr, "6 GHz scan request failed: 0x%08x\n", (unsigned)rc);
    return rc != KERN_SUCCESS;
}
