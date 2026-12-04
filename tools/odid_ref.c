/* Reference harness for differential testing against the normative C library
 * (opendroneid-core-c). Builds a fixed message pack, or decodes a hex pack and
 * prints the fields the Python decoder must match. Test-only; no radio.
 *
 * build: clang -I<odid>/libopendroneid <odid>/libopendroneid/opendroneid.c \
 *             tools/odid_ref.c -o build/odid_ref -lm
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <opendroneid.h>

static int hex2bin(const char *hex, uint8_t *out, int max) {
    int n = 0;
    while (hex[0] && hex[1] && n < max) {
        unsigned int v;
        if (sscanf(hex, "%2x", &v) != 1) return -1;
        out[n++] = (uint8_t)v;
        hex += 2;
    }
    return n;
}

static void print_hex(const uint8_t *b, int n) {
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static int do_encode(void) {
    ODID_BasicID_data basic; ODID_BasicID_encoded basic_enc;
    ODID_Location_data loc;  ODID_Location_encoded loc_enc;
    ODID_System_data sys;    ODID_System_encoded sys_enc;
    ODID_OperatorID_data op; ODID_OperatorID_encoded op_enc;
    ODID_SelfID_data self;   ODID_SelfID_encoded self_enc;
    ODID_MessagePack_data pack; ODID_MessagePack_encoded pack_enc;

    odid_initBasicIDData(&basic);
    basic.IDType = ODID_IDTYPE_SERIAL_NUMBER;
    basic.UAType = ODID_UATYPE_HELICOPTER_OR_MULTIROTOR;
    strncpy(basic.UASID, "1596F3D2A1B4C8E0", sizeof(basic.UASID) - 1);
    encodeBasicIDMessage(&basic_enc, &basic);

    odid_initLocationData(&loc);
    loc.Status = ODID_STATUS_AIRBORNE;
    loc.Direction = 215.7f;
    loc.SpeedHorizontal = 5.4f;
    loc.SpeedVertical = 5.25f;
    loc.Latitude = 26.0922;
    loc.Longitude = -80.1167;
    loc.AltitudeBaro = 44.0f;
    loc.AltitudeGeo = 45.5f;
    loc.HeightType = ODID_HEIGHT_REF_OVER_GROUND;
    loc.Height = 90.0f;
    loc.HorizAccuracy = createEnumHorizontalAccuracy(2.5f);
    loc.VertAccuracy = createEnumVerticalAccuracy(0.5f);
    loc.BaroAccuracy = createEnumVerticalAccuracy(1.5f);
    loc.SpeedAccuracy = createEnumSpeedAccuracy(0.5f);
    loc.TSAccuracy = createEnumTimestampAccuracy(0.5f);
    loc.TimeStamp = 17.5f;
    encodeLocationMessage(&loc_enc, &loc);

    odid_initSystemData(&sys);
    sys.OperatorLocationType = ODID_OPERATOR_LOCATION_TYPE_LIVE_GNSS;
    sys.OperatorLatitude = 26.0928;
    sys.OperatorLongitude = -80.1163;
    sys.AreaCount = 1;
    sys.AreaRadius = 0;
    sys.OperatorAltitudeGeo = 3.0f;
    sys.Timestamp = 17;
    encodeSystemMessage(&sys_enc, &sys);

    odid_initOperatorIDData(&op);
    op.OperatorIdType = ODID_OPERATOR_ID;
    strncpy(op.OperatorId, "BSO-UAS-014", sizeof(op.OperatorId) - 1);
    encodeOperatorIDMessage(&op_enc, &op);

    odid_initSelfIDData(&self);
    self.DescType = ODID_DESC_TYPE_TEXT;
    strncpy(self.Desc, "authorized patrol sweep", sizeof(self.Desc) - 1);
    encodeSelfIDMessage(&self_enc, &self);

    memset(&pack, 0, sizeof(pack));
    pack.SingleMessageSize = ODID_MESSAGE_SIZE;
    pack.MsgPackSize = 5;
    memcpy(&pack.Messages[0], &basic_enc, ODID_MESSAGE_SIZE);
    memcpy(&pack.Messages[1], &loc_enc, ODID_MESSAGE_SIZE);
    memcpy(&pack.Messages[2], &sys_enc, ODID_MESSAGE_SIZE);
    memcpy(&pack.Messages[3], &op_enc, ODID_MESSAGE_SIZE);
    memcpy(&pack.Messages[4], &self_enc, ODID_MESSAGE_SIZE);
    if (encodeMessagePack(&pack_enc, &pack) != ODID_SUCCESS) { fprintf(stderr, "pack fail\n"); return 1; }

    printf("pack=");
    print_hex((const uint8_t *)&pack_enc, 3 + 5 * ODID_MESSAGE_SIZE);
    printf("loc=");   print_hex((const uint8_t *)&loc_enc, ODID_MESSAGE_SIZE);
    printf("basic="); print_hex((const uint8_t *)&basic_enc, ODID_MESSAGE_SIZE);
    printf("sys=");   print_hex((const uint8_t *)&sys_enc, ODID_MESSAGE_SIZE);
    return 0;
}

static int do_decode(const char *hex) {
    uint8_t buf[300];
    int n = hex2bin(hex, buf, sizeof(buf));
    if (n < 3) return 2;
    int count = buf[2];
    int printed = 0;
    for (int i = 0; i < count; i++) {
        const uint8_t *m = buf + 3 + i * 25;
        if (3 + (i + 1) * 25 > n) break;
        ODID_Message_encoded enc;
        memcpy(enc.rawData, m, ODID_MESSAGE_SIZE);
        switch (m[0] >> 4) {
        case ODID_MESSAGETYPE_BASIC_ID: {
            ODID_BasicID_data d; decodeBasicIDMessage(&d, &enc.basicId);
            printf("BASIC_ID id_type=%d ua_type=%d uas_id=%.20s\n",
                   d.IDType, d.UAType, d.UASID);
            printed++; break;
        }
        case ODID_MESSAGETYPE_LOCATION: {
            ODID_Location_data d; decodeLocationMessage(&d, &enc.location);
            printf("LOCATION status=%d dir=%.1f spd_h=%.2f spd_v=%.2f "
                   "lat=%.7f lon=%.7f alt_geo=%.1f height=%.1f\n",
                   d.Status, d.Direction, d.SpeedHorizontal, d.SpeedVertical,
                   d.Latitude, d.Longitude, d.AltitudeGeo, d.Height);
            printed++; break;
        }
        case ODID_MESSAGETYPE_SYSTEM: {
            ODID_System_data d; decodeSystemMessage(&d, &enc.system);
            printf("SYSTEM op_lat=%.7f op_lon=%.7f area_count=%d\n",
                   d.OperatorLatitude, d.OperatorLongitude, d.AreaCount);
            printed++; break;
        }
        case ODID_MESSAGETYPE_OPERATOR_ID: {
            ODID_OperatorID_data d; decodeOperatorIDMessage(&d, &enc.operatorId);
            printf("OPERATOR_ID id=%.20s\n", d.OperatorId);
            printed++; break;
        }
        case ODID_MESSAGETYPE_SELF_ID: {
            ODID_SelfID_data d; decodeSelfIDMessage(&d, &enc.selfId);
            printf("SELF_ID desc=%.23s\n", d.Desc);
            printed++; break;
        }
        default: break;
        }
    }
    fprintf(stderr, "decoded %d messages\n", printed);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 1 || strcmp(argv[1], "encode") == 0) return do_encode();
    if (argc == 3 && strcmp(argv[1], "decode") == 0) return do_decode(argv[2]);
    fprintf(stderr, "usage: %s [encode | decode <hex-prefixed-with-3-byte-pack-header>]\n", argv[0]);
    return 1;
}
