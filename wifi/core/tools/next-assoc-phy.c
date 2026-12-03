// SPDX-License-Identifier: ISC
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <string.h>
#include "../src/MtkUserApi.h"

int main(int argc, const char **argv) {
    if (argc != 2 || (strcmp(argv[1], "auto") && strcmp(argv[1], "ax") && strcmp(argv[1], "ac"))) {
        fprintf(stderr, "usage: %s auto|ax|ac\n", argv[0]);
        return 2;
    }
    const uint64_t args[2] = {MTK_TUNE_NEXT_ASSOC_PHY,
                              !strcmp(argv[1], "ax") ? 1u : !strcmp(argv[1], "ac") ? 2u : 0u};
    io_service_t service = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("MtkWlan"));
    if (!service) {
        fprintf(stderr, "MtkWlan was not found\n");
        return 1;
    }
    io_connect_t connection = IO_OBJECT_NULL;
    kern_return_t rc = IOServiceOpen(service, mach_task_self(), 0, &connection);
    IOObjectRelease(service);
    if (rc == KERN_SUCCESS) {
        rc = IOConnectCallScalarMethod(connection, kMtkUcTune, args, 2, NULL, NULL);
        IOServiceClose(connection);
    }
    if (rc != KERN_SUCCESS) fprintf(stderr, "next association limit failed: %#x\n", (unsigned)rc);
    return rc != KERN_SUCCESS;
}
