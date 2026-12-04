// Local TLS and strict 16 KiB binary WebSocket relay for a disposable OpenSSH daemon.
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const { WebSocketServer } = require(process.env.CLOUDSSH_TEST_SSH_WS_MODULE);

const [sshPort, key, cert, stateFile] = process.argv.slice(2);
const limit = 16 * 1024;
const webSocket = new WebSocketServer({ noServer: true, maxPayload: limit });
const httpsServer = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, (request, response) => {
  if (request.url === '/unexpected-redirect') fs.writeFileSync(stateFile + '-redirected', 'redirect followed\n');
  response.writeHead(403).end();
});
httpsServer.on('upgrade', (request, client, head) => {
  if (request.url === '/redirect') {
    client.end(`HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:${httpsServer.address().port}/unexpected-redirect\r\nContent-Length: 0\r\n\r\n`);
    return;
  }
  if (request.url === '/unexpected-redirect') fs.writeFileSync(stateFile + '-redirected', 'redirect followed\n');
  if (request.url !== '/' || request.headers['cf-access-client-id'] !== 'fixture-id' ||
      request.headers['cf-access-client-secret'] !== 'fixture-secret') {
    client.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
    return;
  }
  webSocket.handleUpgrade(request, client, head, (socket) => {
    const server = net.connect(Number(sshPort), '127.0.0.1');
    socket.on('message', (message, binary) => {
      if (!binary || message.length > limit) return socket.close(1003);
      socket.pause();
      server.write(message, () => socket.resume());
    });
    server.on('data', (bytes) => {
      server.pause();
      for (let offset = 0; offset < bytes.length; offset += limit) {
        const next = offset + limit;
        socket.send(bytes.subarray(offset, next), (error) => {
          if (error) server.destroy();
          else if (next >= bytes.length) server.resume();
        });
      }
    });
    socket.on('error', () => server.destroy());
    socket.on('close', () => server.destroy());
    server.on('error', () => socket.close());
    server.on('close', () => socket.close());
  });
});
httpsServer.listen(0, '127.0.0.1', () => fs.writeFileSync(stateFile, String(httpsServer.address().port)));
