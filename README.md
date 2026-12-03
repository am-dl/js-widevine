# js-widevine

pywidevine ported to JavaScript for Node.

## Use

```js
import { readFile } from 'node:fs/promises';
import { Cdm, Device, PSSH } from 'js-widevine';

const device = Device.fromWVD(await readFile('device.wvd'));
const cdm = Cdm.fromDevice(device);
const session = cdm.open();

const challenge = cdm.getLicenseChallenge(session, PSSH.fromKeyIds([kid]));
// send challenge to the license server, then pass the response back
cdm.parseLicense(session, licenseResponse);
console.log(cdm.getContentKey(session));
cdm.close(session);
```

A device file is not included.

## License

GPL-3.0-only. This is a port of pywidevine, which is GPL-3.0, so this port carries the same license.

## References

- pywidevine by rlaphoenix: https://github.com/devine-dl/pywidevine
