/*
 * farmcmds.cpp
 *
 * Home page of code is: https://www.smartmontools.org
 *
 * Copyright (C) 2021 - 2023 Seagate Technology LLC and/or its Affiliates
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"

#define __STDC_FORMAT_MACROS 1
#include <inttypes.h>

#include <smartmon/farmcmds.h>

#include <smartmon/atacmds.h>
#include <smartmon/knowndrives.h>
#include <smartmon/scsicmds.h>

#include <errno.h>
#include <stddef.h>

namespace smartmon {
SMARTMON_BEGIN_VERSION_NAMESPACE

/////////////////////////////////////////////////////////////////////////////////////////
// Seagate ATA Field Access Reliability Metrics (FARM) log (Log 0xA6)

/*
 *  Determines whether the current drive is an ATA Seagate drive
 *
 *  @param  drive:  Pointer to drive struct containing ATA device information (*ata_identify_device)
 *  @param  dbentry:  Pointer to struct containing drive database entries (see drivedb.h) (drive_settings*)
 *  @return True if the drive is a Seagate drive, false otherwise (bool)
 */
bool ataIsSeagate(const ata_identify_device& drive, const drive_settings* dbentry) {
  if (dbentry && str_starts_with(dbentry->modelfamily, "Seagate")) {
    return true;
  }
  char model[40 + 1];
  format_char_array(model, drive.model);
  if (regular_expression("^ST[0-9]{3,5}[A-Z]{2}[A-Z0-9]{3,5}(-.*)?$").full_match(model)) {
    return true;
  }
  return false;
}


/*
 *  Reads vendor-specific FARM log (GP Log 0xA6) data from Seagate
 *  drives and parses data into FARM log structures
 *  Returns parsed structure as defined in atacmds.h
 *
 *  @param  device:   Pointer to instantiated device object (ata_device*)
 *  @param  farmLog:  Reference to parsed data in structure(s) with named members (ataFarmLog&)
 *  @param  nsectors: Number of 512-byte sectors in this log (unsigned int)
 *  @return true if read successful, false otherwise (bool)
 */
bool ataReadFarmLog(ata_device* device, ataFarmLog& farmLog, unsigned nsectors) {
  // Set up constants for FARM log
  const size_t FARM_PAGE_SIZE = 16384;
  const size_t FARM_ATTRIBUTE_SIZE = 8;
  const size_t FARM_MAX_PAGES = 6;
  const size_t FARM_SECTOR_SIZE = FARM_PAGE_SIZE * FARM_MAX_PAGES / nsectors;
  const unsigned FARM_SECTORS_PER_PAGE = nsectors / FARM_MAX_PAGES;
  const size_t FARM_CURRENT_PAGE_DATA_SIZE[FARM_MAX_PAGES] = {
    sizeof(ataFarmHeader),
    sizeof(ataFarmDriveInformation),
    sizeof(ataFarmWorkloadStatistics),
    sizeof(ataFarmErrorStatistics),
    sizeof(ataFarmEnvironmentStatistics),
    sizeof(ataFarmReliabilityStatistics) };
  farmLog = { };
  unsigned numSectorsToRead = (sizeof(ataFarmHeader) / FARM_SECTOR_SIZE) + 1;
  // Go through each of the six pages of the FARM log
  for (unsigned page = 0; page < FARM_MAX_PAGES; page++) {
    // Reset the buffer
    uint8_t pageBuffer[FARM_PAGE_SIZE] = { };
    // Reset the current FARM log page
    uint64_t currentFarmLogPage[FARM_PAGE_SIZE / FARM_ATTRIBUTE_SIZE] = { };
    // Read the desired quantity of sectors from the current page into the buffer
    bool readSuccessful = ata_read_log_ext(device, 0xA6, 0, page * FARM_SECTORS_PER_PAGE, pageBuffer, numSectorsToRead);
    if (!readSuccessful)
      return device->set_err(EIO, "Read FARM Log page %u: %s", page, device->get_errmsg());
    // Read the page from the buffer, one attribute (8 bytes) at a time
    for (unsigned pageOffset = 0; pageOffset < FARM_CURRENT_PAGE_DATA_SIZE[page]; pageOffset += FARM_ATTRIBUTE_SIZE) {
      uint64_t currentMetric = 0;
      // Read each attribute from the buffer, one byte at a time (combine 8 bytes, little endian)
      for (unsigned byteOffset = 0; byteOffset < FARM_ATTRIBUTE_SIZE - 1; byteOffset++) {
        currentMetric |= (uint64_t)(pageBuffer[pageOffset + byteOffset] |
                                        (pageBuffer[pageOffset + byteOffset + 1] << 8)) << (byteOffset * 8);
      }
      // Check the status bit and strip it off if necessary
      if (currentMetric >> 56 == 0xC0) {
        currentMetric &= 0x00FFFFFFFFFFFFFFULL;
      } else {
        currentMetric = 0;
      }
      // Page 0 is the log header, so check the log signature to verify this is a FARM log
      if (page == 0 && pageOffset == 0) {
        if (currentMetric != 0x00004641524D4552)
          return device->set_err(EIO, "FARM log header is invalid (log signature=0x%" PRIx64 ")", currentMetric);
      }
      // Store value in structure for access to log by metric name
      currentFarmLogPage[pageOffset / FARM_ATTRIBUTE_SIZE] = currentMetric;
    }
    // Copies array values to struct for named member access
    // Check number of sectors to read for next page
    switch (page) {
      case 0:
        memcpy(&farmLog.header, currentFarmLogPage, sizeof(farmLog.header));
        numSectorsToRead = (sizeof(ataFarmDriveInformation) / FARM_SECTOR_SIZE) + 1;
        break;
      case 1:
        memcpy(&farmLog.driveInformation, currentFarmLogPage, sizeof(farmLog.driveInformation));
        numSectorsToRead = (sizeof(ataFarmWorkloadStatistics) / FARM_SECTOR_SIZE) + 1;
        break;
      case 2:
        memcpy(&farmLog.workload, currentFarmLogPage, sizeof(farmLog.workload));
        numSectorsToRead = (sizeof(ataFarmErrorStatistics) / FARM_SECTOR_SIZE) + 1;
        break;
      case 3:
        memcpy(&farmLog.error, currentFarmLogPage, sizeof(farmLog.error));
        numSectorsToRead = (sizeof(ataFarmEnvironmentStatistics) / FARM_SECTOR_SIZE) + 1;
        break;
      case 4:
        memcpy(&farmLog.environment, currentFarmLogPage, sizeof(farmLog.environment));
        numSectorsToRead = (sizeof(ataFarmReliabilityStatistics) / FARM_SECTOR_SIZE) + 1;
        break;
      case 5:
        memcpy(&farmLog.reliability, currentFarmLogPage, sizeof(farmLog.reliability));
        break;
    }
  }
  return true;
}

/////////////////////////////////////////////////////////////////////////////////////////
// Seagate SCSI Field Access Reliability Metrics (FARM) log (Log page 0x3D, sub-page 0x3)


/*
 *  Determines whether the current drive is a SCSI Seagate drive
 *
 *  @param  scsi_vendor:  Text of SCSI vendor field (char*)
 *  @return True if the drive is a Seagate drive, false otherwise (bool)
 */
bool scsiIsSeagate(char* scsi_vendor) {
  return (0 == memcmp(scsi_vendor, "SEAGATE", strlen("SEAGATE")));
}
/*
 *  Resolves the destination member (byte offset and size) inside scsiFarmLog
 *  for a given FARM parameter code
 *
 *  @param  code:  FARM parameter code from the parameter header (uint16_t)
 *  @param  offset: Output, byte offset of the destination member relative to scsiFarmLog (size_t&)
 *  @param  capacity: Output, size of the destination member including the 4-byte parameter header (size_t&)
 *  @return True if the parameter code is stored in this build, false otherwise (bool)
 */
static bool farmParameterLayout(uint16_t code, size_t &offset, size_t &capacity) {
  switch (code) {
  case 0x00:
    offset = offsetof(scsiFarmLog, header);
    capacity = sizeof(scsiFarmHeader);
    return true;
  case 0x01:
    offset = offsetof(scsiFarmLog, driveInformation);
    capacity = sizeof(scsiFarmDriveInformation);
    return true;
  case 0x02:
    offset = offsetof(scsiFarmLog, workload);
    capacity = sizeof(scsiFarmWorkloadStatistics);
    return true;
  case 0x03:
    offset = offsetof(scsiFarmLog, error);
    capacity = sizeof(scsiFarmErrorStatistics);
    return true;
  case 0x04:
    offset = offsetof(scsiFarmLog, environment);
    capacity = sizeof(scsiFarmEnvironmentStatistics);
    return true;
  case 0x05:
    offset = offsetof(scsiFarmLog, reliability);
    capacity = sizeof(scsiFarmReliabilityStatistics);
    return true;
  case 0x06:
    offset = offsetof(scsiFarmLog, driveInformation2);
    capacity = sizeof(scsiFarmDriveInformation2);
    return true;
  case 0x07:
    offset = offsetof(scsiFarmLog, environment2);
    capacity = sizeof(scsiFarmEnvironmentStatistics2);
    return true;
  default:
    break;
  }
  // "By Head" parameters 0x10-0x29, 0x30-0x35, 0x40-0x4E: 47 contiguous
  // identical scsiFarmByHead members (47 slots)
  {
    size_t byHeadIndex;
    if (code >= 0x10 && code <= 0x29)
    {
      byHeadIndex = code - 0x10;
    }
    else if (code >= 0x30 && code <= 0x35)
    {
      byHeadIndex = (0x2A - 0x10) + (code - 0x30);
    }
    else if (code >= 0x40 && code <= 0x4E)
    {
      byHeadIndex = (0x2A - 0x10) + (0x36 - 0x30) + (code - 0x40);
    }
    else
    {
      // Actuator parameters 0x50-0x52, 0x60-0x62, 0x70-0x72, 0x80-0x82
      if (code >= 0x50 && code <= 0x82) {
        const size_t group = (code - 0x50) / 0x10; // 0x5x..0x8x -> 0..3
        const size_t field = code % 0x10;          // 0=ByActuator, 1=FLED, 2=Reallocation
        if (field <= 2) {
          static const size_t actuatorOffsets[4][3] = {{offsetof(scsiFarmLog, actuator0), offsetof(scsiFarmLog, actuatorFLED0), offsetof(scsiFarmLog, actuatorReallocation0)},
                                                        {offsetof(scsiFarmLog, actuator1), offsetof(scsiFarmLog, actuatorFLED1), offsetof(scsiFarmLog, actuatorReallocation1)},
                                                        {offsetof(scsiFarmLog, actuator2), offsetof(scsiFarmLog, actuatorFLED2), offsetof(scsiFarmLog, actuatorReallocation2)},
                                                        {offsetof(scsiFarmLog, actuator3), offsetof(scsiFarmLog, actuatorFLED3), offsetof(scsiFarmLog, actuatorReallocation3)}};
          static const size_t actuatorSizes[3] = {sizeof(scsiFarmByActuator), sizeof(scsiFarmByActuatorFLED), sizeof(scsiFarmByActuatorReallocation)};
          offset = actuatorOffsets[group][field];
          capacity = actuatorSizes[field];
          return true;
        }
      }
      return false;
    }
    offset = offsetof(scsiFarmLog, reserved) + byHeadIndex * sizeof(scsiFarmByHead);
    capacity = sizeof(scsiFarmByHead);
    return true;
  }
}

/*
 *  Reads vendor-specific FARM log (SCSI log page 0x3D, sub-page 0x3) data from Seagate
 *  drives and parses data into FARM log structures
 *  Returns parsed structure as defined in scsicmds.h
 *
 *  @param  device: Pointer to instantiated device object (scsi_device*)
 *  @param  farmLog:  Reference to parsed data in structure(s) with named members (scsiFarmLog&)
 *  @return true if read successful, false otherwise (bool)
 */
bool scsiReadFarmLog(scsi_device* device, scsiFarmLog& farmLog) {
  const uint32_t LOG_RESP_LONG_LEN = ((62 * 256) + 252);
  const size_t FARM_ATTRIBUTE_SIZE = 8;
  uint8_t gBuf[LOG_RESP_LONG_LEN] = {};
  farmLog = {};
  if (0 != scsiLogSense(device, SEAGATE_FARM_LPAGE, SEAGATE_FARM_CURRENT_L_SPAGE, gBuf, LOG_RESP_LONG_LEN, 0))
    return false;
  // Log page header
  farmLog.pageHeader.pageCode = gBuf[0];
  farmLog.pageHeader.subpageCode = gBuf[1];
  farmLog.pageHeader.pageLength = gBuf[2] << 8 | gBuf[3];
  // Clamp the reported pageLength to the buffer so the walk can never
  // read past gBuf
  unsigned pageLength = farmLog.pageHeader.pageLength;
  if (pageLength > LOG_RESP_LONG_LEN - sizeof(scsiFarmPageHeader))
    pageLength = LOG_RESP_LONG_LEN - (unsigned)sizeof(scsiFarmPageHeader);
  const unsigned pageEnd = (unsigned)sizeof(scsiFarmPageHeader) + pageLength;
  // Get rest of log
  // Direct walk: each step is one complete parameter (4-byte header +
  // parameterLength payload); parameters are written as they are processed,
  // so the last parameter needs no special flush
  bool firstParameter = true;
  for (unsigned cursor = sizeof(scsiFarmPageHeader); cursor < pageEnd;) {
    // Parameter header must fit entirely within the page
    if (pageEnd - cursor < sizeof(scsiFarmParameterHeader))
      break;
    // Set parameter header values
    scsiFarmParameterHeader currentParameterHeader = scsiFarmParameterHeader();
    currentParameterHeader.parameterCode = (gBuf[cursor] << 8) | gBuf[cursor + 1];
    currentParameterHeader.parameterControl = gBuf[cursor + 2];
    currentParameterHeader.parameterLength = gBuf[cursor + 3];
    const unsigned payloadOffset = cursor + sizeof(scsiFarmParameterHeader);
    unsigned payloadLength = currentParameterHeader.parameterLength;
    // Payload must fit entirely within the page; clamp if it does not
    if (payloadLength > pageEnd - payloadOffset)
      payloadLength = pageEnd - payloadOffset;
    // Resolve the destination member in the struct for this parameter code;
    // unknown codes are walked over without being stored
    size_t currentParameterOffset = 0;
    size_t currentParameterCapacity = 0;
    if (farmParameterLayout(currentParameterHeader.parameterCode, currentParameterOffset, currentParameterCapacity)) {
      // Copy no more than the destination member can hold: newer drives
      // report longer parameters than this build's structures store; the
      // walk below still advances by the full wire length
      unsigned copyLength = (unsigned)(currentParameterCapacity - sizeof(scsiFarmParameterHeader));
      if (payloadLength < copyLength)
        copyLength = payloadLength;
      // Metrics are 8-byte units; drop a trailing partial metric if any
      copyLength -= copyLength % FARM_ATTRIBUTE_SIZE;
      char *destination = reinterpret_cast<char *>(&farmLog) + currentParameterOffset;
      // Copy parameter header to struct
      memcpy(destination,
              &currentParameterHeader,
              sizeof(scsiFarmParameterHeader));
      // Copy the metrics to struct (skip parameter header which has already been assigned)
      for (unsigned i = 0; i < copyLength / FARM_ATTRIBUTE_SIZE; i++) {
        uint64_t currentMetric = 0;
        // Read each attribute from the buffer, one byte at a time (combine 8 bytes, big endian)
        for (unsigned byteOffset = 0; byteOffset < FARM_ATTRIBUTE_SIZE; byteOffset++) {
          currentMetric |= (uint64_t)(gBuf[payloadOffset + i * FARM_ATTRIBUTE_SIZE + byteOffset]) << ((7 - byteOffset) * 8);
        }
        // Check the status bit and strip it off if necessary
        if (currentMetric >> 56 == 0xC0) {
          currentMetric &= 0x00FFFFFFFFFFFFFFULL;
        }
        else {
          currentMetric = 0;
        }
        // First parameter, first metric is the log signature: check it to
        // verify this is a FARM log
        if (firstParameter && i == 0) {
          if (currentMetric != 0x00004641524D4552)
            return device->set_err(EIO, "FARM log header is invalid (log signature=0x%" PRIx64 ")", currentMetric);
        }
        memcpy(destination + sizeof(scsiFarmParameterHeader) + i * FARM_ATTRIBUTE_SIZE,
                &currentMetric,
                sizeof(currentMetric));
      }
    }
    // Advance by the wire length (unknown parameters are skipped this way)
    cursor = payloadOffset + currentParameterHeader.parameterLength;
    firstParameter = false;
  }
  return true;
}

SMARTMON_END_VERSION_NAMESPACE
} // namespace smartmon
