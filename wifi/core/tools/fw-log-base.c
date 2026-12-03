// SPDX-License-Identifier: ISC
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "../src/MtkUserApi.h"

static int request(io_connect_t connection, unsigned key) {
    const uint64_t args[] = {key, 0};
    const kern_return_t rc = IOConnectCallScalarMethod(connection, kMtkUcTune, args, 2, NULL, NULL);
    if (rc) fprintf(stderr, "driver request %u failed: 0x%08x\n", key, (unsigned)rc);
    return rc == KERN_SUCCESS;
}

static int record(io_service_t service, CFStringRef key, char *line, size_t size) {
    CFTypeRef item = IORegistryEntryCreateCFProperty(service, key, NULL, 0);
    int ok = item && CFGetTypeID(item) == CFStringGetTypeID() &&
             CFStringGetCString((CFStringRef)item, line, size, kCFStringEncodingUTF8);
    if (item) CFRelease(item);
    return ok;
}

int main(int argc, char **argv) {
    int headers = argc == 2 && !strcmp(argv[1], "--headers");
    int records = argc == 2 && !strcmp(argv[1], "--records");
    int config = argc == 2 && !strcmp(argv[1], "--config");
    int window = argc == 2 && !strcmp(argv[1], "--sram-window");
    int csi = argc == 2 && !strcmp(argv[1], "--csi");
    int ipi = argc == 2 && !strcmp(argv[1], "--ipi");
    if (argc != 1 && !headers && !records && !config && !window && !csi && !ipi) {
        fprintf(stderr, "usage: %s [--headers|--records|--config|--sram-window|--csi|--ipi]\n", argv[0]);
        return 2;
    }
    io_service_t service = IOServiceGetMatchingService(MACH_PORT_NULL, IOServiceMatching("MtkWlan"));
    if (!service) {
        fprintf(stderr, "MtkWlan service unavailable\n");
        return 1;
    }
    io_connect_t connection = IO_OBJECT_NULL;
    kern_return_t rc = IOServiceOpen(service, mach_task_self(), 0, &connection);
    int result = 1;
    char line[768];
    if (rc != KERN_SUCCESS) fprintf(stderr, "MtkWlan open failed: 0x%08x\n", (unsigned)rc);
    else if (csi) {
        if (request(connection, MTK_TUNE_CSI_CAPTURE)) {
            char status[2048];
            for (unsigned i = 0; i < 150; ++i) {
                if (record(service, CFSTR("MtkCsiCapture"), status, sizeof(status)) &&
                    !strncmp(status, "phase=done ", 11)) {
                    puts(status);
                    // Completion covers capture and cleanup. A missing sample is visible to the caller.
                    result = strstr(status, " reason=metadata ") && strstr(status, " cleanup=confirmed ") &&
                             !strstr(status, " frames=0 ") ? 0 : 1;
                    CFStringRef ranges[] = {CFSTR("MtkCsiRange0"), CFSTR("MtkCsiRange1")};
                    for (unsigned k = 0; k < 2; ++k)
                        if (record(service, ranges[k], line, sizeof(line))) puts(line);
                    break;
                }
                if (i == 149) fprintf(stderr, "no final CSI report; inspect MtkCsiCapture for STOP status\n");
                else usleep(100000);
            }
        }
    } else if (ipi) {
        if (request(connection, MTK_TUNE_IPI_PROBE)) {
            for (unsigned i = 0; i < 60; ++i) {
                if (record(service, CFSTR("MtkIpiProbe"), line, sizeof(line)) &&
                    strncmp(line, "phase=waiting ", 14)) {
                    puts(line);
                    result = strncmp(line, "phase=complete ", 15) != 0;
                    break;
                }
                if (i == 59) fprintf(stderr, "no final histogram report\n");
                else usleep(100000);
            }
        }
    } else if (window) {
        if (request(connection, MTK_TUNE_SRAM_WINDOW)) {
            for (unsigned i = 0; i < 380; ++i) {
                if (record(service, CFSTR("MtkSramWindow"), line, sizeof(line)) && strncmp(line, "pending ", 8)) {
                    puts(line);
                    result = strncmp(line, "completed ", 10) != 0;
                    CFStringRef rows[] = {CFSTR("MtkSramWindowBefore"), CFSTR("MtkSramWindowAfter")};
                    for (unsigned k = 0; k < 2; ++k) {
                        if (record(service, rows[k], line, sizeof(line))) puts(line);
                        else if (!result) result = 1;
                    }
                    break;
                }
                if (i == 379) fprintf(stderr, "no final driver report; inspect MtkSramWindow for rollback state\n");
                else usleep(20000);
            }
        }
    } else if (config) {
        CFStringRef keys[] = {CFSTR("MtkFwLogDropFront"), CFSTR("MtkFwLogSemaEn"), CFSTR("MtkFwLogEvtBlock")};
        if (request(connection, MTK_TUNE_FW_LOG_CONFIG)) {
            for (unsigned i = 0; i < 125; ++i) {
                if (record(service, CFSTR("MtkFwLogConfig"), line, sizeof(line)) && strncmp(line, "pending ", 8)) {
                    puts(line);
                    result = strncmp(line, "verified ", 9) != 0;
                    for (unsigned j = 0; j < sizeof(keys)/sizeof(keys[0]); ++j) {
                        if (record(service, keys[j], line, sizeof(line))) {
                            puts(line);
                            if (strncmp(line, "verified ", 9)) result = 1;
                        } else {
                            fprintf(stderr, "missing customer config result %u\n", j);
                            result = 1;
                        }
                    }
                    break;
                }
                if (i == 124) fprintf(stderr, "driver has not published final customer config results\n");
                else usleep(20000);
            }
        }
    } else if (request(connection, MTK_TUNE_FW_LOG_BASE)) {
        for (unsigned i = 0; i < 100; ++i) {
            if (record(service, CFSTR("MtkFwLogBaseQuery"), line, sizeof(line)) && strncmp(line, "pending ", 8)) {
                puts(line);
                if (strncmp(line, "returned ", 9)) break;
                if (records) {
                    if (request(connection, MTK_TUNE_FW_LOG_DATA) &&
                        record(service, CFSTR("MtkFwLogRingSummary"), line, sizeof(line))) {
                        puts(line);
                        result = strncmp(line, "observed ", 9) != 0;
                    }
                } else if (!headers) result = 0;
                else if (request(connection, MTK_TUNE_FW_LOG_HEADER) &&
                         record(service, CFSTR("MtkFwLogRingHeaders"), line, sizeof(line))) {
                    puts(line);
                    result = strncmp(line, "headers-ready ", 14) != 0;
                }
                break;
            }
            if (i == 99) fprintf(stderr, "driver has not published a final GET_BASE record\n");
            else usleep(20000);
        }
    }
    if (connection) IOServiceClose(connection);
    IOObjectRelease(service);
    return result;
}
