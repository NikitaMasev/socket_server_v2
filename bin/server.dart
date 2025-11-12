import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart' as shelf_io;
import 'package:shelf_web_socket/shelf_web_socket.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

// тот же ключ, что WS_AEAD_KEY в прошивке
final wsKeyBytes = Uint8List.fromList(
  List<int>.generate(32, (i) => i),
); // 0x00..0x1F
final wsSecretKey = SecretKey(wsKeyBytes);
final cipher = Chacha20.poly1305Aead();

const int wsHeaderLen = 11;
const int wsNonceLen = 12;
const int wsTagLen = 16;
const int wsPayloadLen = 16; // SpiderWsPayload

Future<void> main() async {
  final handler = webSocketHandler((final wsc, final _) => _handleWs(wsc));

  final server = await shelf_io.serve(
    (Request req) {
      if (req.url.path == 'ws') {
        return handler(req);
      }
      return Response.notFound('Not found');
    },
    InternetAddress.anyIPv4,
    8080,
  );

  print('WS server: ws://${server.address.address}:${server.port}/ws');
}

void _handleWs(WebSocketChannel ws) {
  print('Client connected');

  ws.stream.listen(
    (message) async {
      if (message is List<int>) {
        await _handleBinary(Uint8List.fromList(message));
      } else {
        print('Text frame ignored: $message');
      }
    },
    onDone: () {
      print('Client disconnected');
    },
    onError: (e, st) {
      print('WS error: $e');
    },
  );
}

Future<void> _handleBinary(Uint8List data) async {
  final expectedLen = wsHeaderLen + wsNonceLen + wsPayloadLen + wsTagLen;
  if (data.length != expectedLen) {
    print('Frame length mismatch: ${data.length} != $expectedLen');
    return;
  }

  final header = data.sublist(0, wsHeaderLen);
  final nonce = data.sublist(wsHeaderLen, wsHeaderLen + wsNonceLen);
  final ct = data.sublist(
    wsHeaderLen + wsNonceLen,
    wsHeaderLen + wsNonceLen + wsPayloadLen,
  );
  final tag = data.sublist(wsHeaderLen + wsNonceLen + wsPayloadLen);

  // Проверим MAGIC + версию
  if (header[0] != 0xB2 || header[1] != 0xE4 || header[2] != 0x01) {
    print('Bad WS MAGIC/VER: ${header[0]}, ${header[1]}, ver=${header[2]}');
    return;
  }

  final srcId = header[3];
  final dstId = header[4];
  final type = header[5];
  final cnt32 = _be32(header, 6);
  final plLen = header[10];
  if (plLen != wsPayloadLen) {
    print('PL_LEN mismatch: $plLen');
    return;
  }

  // Дешифруем с aad = header
  final box = SecretBox(ct, nonce: nonce, mac: Mac(tag));
  List<int> clear;
  try {
    clear = await cipher.decrypt(box, secretKey: wsSecretKey, aad: header);
  } on SecretBoxAuthenticationError {
    print('Bad MAC, drop frame');
    return;
  } catch (e) {
    print('Decrypt error: $e');
    return;
  }

  if (clear.length != wsPayloadLen) {
    print('Plain length mismatch: ${clear.length}');
    return;
  }

  final payload = Uint8List.fromList(clear);
  final bd = ByteData.sublistView(payload);

  final double temperature = bd.getFloat32(0, Endian.little);
  final double humidity = bd.getFloat32(4, Endian.little);
  final double temperatureExt = bd.getFloat32(8, Endian.little);
  final int ts = bd.getUint32(12, Endian.little);

  final dtUtc = DateTime.fromMillisecondsSinceEpoch(ts * 1000, isUtc: true);
  final dtLocal = dtUtc.toLocal();

  print(
    'WS RX: src=$srcId dst=$dstId type=0x${type.toRadixString(16)} '
    'cnt=$cnt32 at $dtLocal '
    'T=${temperature.toStringAsFixed(2)}°C '
    'H=${humidity.toStringAsFixed(1)}% '
    'Tex=${temperatureExt.toStringAsFixed(2)}°C',
  );
}

int _be32(List<int> b, int off) {
  return (b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3];
}
