'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require fs';
'require ui';
'require poll';

var callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: ['name'],
	expect: { '': {} }
});

var callNetworkDump = rpc.declare({
	object: 'network.interface',
	method: 'dump',
	expect: { 'interface': [] }
});

function isServiceRunning(res) {
	var svc = res && res['tg-ws-proxy'];
	if (!svc || !svc.instances)
		return false;

	return Object.keys(svc.instances).some(function(key) {
		return svc.instances[key] && svc.instances[key].running;
	});
}

function getLanIp(ifaces, listenHost) {
	if (listenHost && listenHost !== '0.0.0.0' && listenHost !== '::')
		return listenHost;

	if (Array.isArray(ifaces)) {
		for (var i = 0; i < ifaces.length; i++) {
			var iface = ifaces[i];
			if (iface['interface'] === 'lan' && Array.isArray(iface['ipv4-address']) && iface['ipv4-address'].length > 0) {
				if (iface['ipv4-address'][0].address)
					return String(iface['ipv4-address'][0].address).split('/')[0];
			}
		}
	}

	var uciIp = uci.get('network', 'lan', 'ipaddr');
	if (uciIp)
		return String(uciIp).split('/')[0];

	return (window && window.location && window.location.hostname) ? window.location.hostname : '192.168.1.1';
}

function stringToHex(str) {
	var bytes;
	if (typeof TextEncoder !== 'undefined') {
		bytes = new TextEncoder().encode(str);
	} else {
		var utf8 = unescape(encodeURIComponent(str));
		bytes = [];
		for (var i = 0; i < utf8.length; i++)
			bytes.push(utf8.charCodeAt(i));
	}

	var hex = '';
	for (var j = 0; j < bytes.length; j++) {
		var b = bytes[j].toString(16);
		hex += (b.length === 1 ? '0' : '') + b;
	}
	return hex;
}

function generateHex32() {
	var bytes = new Uint8Array(16);
	window.crypto.getRandomValues(bytes);
	var out = '';
	for (var i = 0; i < bytes.length; i++) {
		var h = bytes[i].toString(16);
		out += (h.length === 1 ? '0' : '') + h;
	}
	return out;
}

function buildTgLink(ip, port, secret, fakeTlsDomain) {
	if (!secret || !/^[0-9a-fA-F]{32}$/.test(secret))
		return null;

	var cleanSecret = secret.toLowerCase();
	var cleanDomain = fakeTlsDomain ? String(fakeTlsDomain).trim() : '';
	var fullSecret = cleanDomain
		? ('ee' + cleanSecret + stringToHex(cleanDomain))
		: ('dd' + cleanSecret);

	return 'tg://proxy?server=' + encodeURIComponent(ip) +
		'&port=' + encodeURIComponent(port || '1443') +
		'&secret=' + fullSecret;
}

function copyText(text) {
	if (navigator.clipboard && navigator.clipboard.writeText) {
		return navigator.clipboard.writeText(text);
	}

	return new Promise(function(resolve, reject) {
		var ta = document.createElement('textarea');
		ta.value = text;
		ta.style.position = 'fixed';
		ta.style.opacity = '0';
		document.body.appendChild(ta);
		ta.select();
		try {
			var ok = document.execCommand('copy');
			document.body.removeChild(ta);
			if (ok)
				resolve();
			else
				reject(new Error('execCommand copy failed'));
		} catch (err) {
			document.body.removeChild(ta);
			reject(err);
		}
	});
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('tg-ws-proxy'),
			uci.load('network'),
			callServiceList('tg-ws-proxy').catch(function() { return {}; }),
			callNetworkDump().catch(function() { return []; })
		]);
	},

	render: function(data) {
		var serviceRes = data[2] || {};
		var ifaces = data[3] || [];

		var badgeEl = E('span', {
			'class': 'label',
			'style': 'display:inline-block;padding:3px 8px;border-radius:3px;font-weight:bold;color:#fff;'
		});
		var linkContainerEl = E('span', { 'style': 'word-break:break-all;' });
		var currentLink = null;

		var copyBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action',
			'style': 'margin-left:8px;',
			'click': function() {
				if (!currentLink)
					return;
				copyText(currentLink).then(function() {
					ui.addNotification(null, E('p', _('Telegram proxy link copied to clipboard.')), 'info');
				}).catch(function(err) {
					ui.addNotification(null, E('p', _('Failed to copy link: %s').format(err.message || err)), 'warning');
				});
			}
		}, _('Copy Link'));

		var restartBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-apply',
			'style': 'margin-left:8px;',
			'click': ui.createHandlerFn(this, function() {
				return fs.exec('/etc/init.d/tg-ws-proxy', ['restart']).then(function() {
					ui.addNotification(null, E('p', _('Service restart requested.')), 'info');
				}).catch(function(err) {
					ui.addNotification(null, E('p', _('Failed to restart service: %s').format(err.message || err)), 'error');
				});
			})
		}, _('Restart Service'));

		function updateStatusUI(svcRes, netIfaces) {
			var running = isServiceRunning(svcRes);
			badgeEl.style.backgroundColor = running ? '#2e7d32' : '#c62828';
			badgeEl.textContent = running ? _('Running') : _('Stopped');

			var host = uci.get('tg-ws-proxy', 'main', 'host') || '0.0.0.0';
			var port = uci.get('tg-ws-proxy', 'main', 'port') || '1443';
			var secret = uci.get('tg-ws-proxy', 'main', 'secret') || '';
			var fakeTlsDomain = uci.get('tg-ws-proxy', 'main', 'fake_tls_domain') || '';
			var lanIp = getLanIp(netIfaces, host);

			currentLink = buildTgLink(lanIp, port, secret, fakeTlsDomain);
			while (linkContainerEl.firstChild)
				linkContainerEl.removeChild(linkContainerEl.firstChild);

			if (currentLink) {
				linkContainerEl.appendChild(E('a', {
					'href': currentLink,
					'style': 'font-family:monospace;'
				}, currentLink));
				copyBtn.disabled = false;
			} else {
				linkContainerEl.appendChild(E('em', {},
					_('Secret is not set yet. It will be auto-generated when the service starts, or generate one below.')));
				copyBtn.disabled = true;
			}
		}

		updateStatusUI(serviceRes, ifaces);

		poll.add(function() {
			return Promise.all([
				callServiceList('tg-ws-proxy').catch(function() { return {}; }),
				callNetworkDump().catch(function() { return ifaces; }),
				uci.load('tg-ws-proxy').catch(function() { return null; })
			]).then(function(res) {
				updateStatusUI(res[0], res[1]);
			});
		}, 5);

		var statusBox = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Service Status')),
			E('div', { 'class': 'cbi-section-node' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Status')),
					E('div', { 'class': 'cbi-value-field' }, [
						badgeEl,
						restartBtn
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Telegram Proxy Link')),
					E('div', { 'class': 'cbi-value-field' }, [
						linkContainerEl,
						copyBtn
					])
				])
			])
		]);

		var m = new form.Map('tg-ws-proxy', _('TG WS Proxy'),
			_('Lightweight MTProto over WebSocket proxy for Telegram, tuned for OpenWrt routers.'));

		var s = m.section(form.NamedSection, 'main', 'proxy');
		s.addremove = false;
		s.anonymous = false;

		s.tab('general', _('General Settings'));
		s.tab('advanced', _('Advanced Settings'));
		s.tab('dpi', _('DPI Bypass'));
		s.tab('logs', _('Logs'));

		var o;

		/* General Tab */
		o = s.taboption('general', form.Flag, 'enabled', _('Enable'));
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'host', _('Listen Host'));
		o.datatype = 'ipaddr';
		o.placeholder = '0.0.0.0';
		o.default = '0.0.0.0';
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'port', _('Listen Port'));
		o.datatype = 'port';
		o.placeholder = '1443';
		o.default = '1443';
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'secret', _('MTProto Secret'),
			_('32 lowercase hex characters. Leave empty to auto-generate on first service start.'));
		o.placeholder = _('Auto-generated on start if empty');
		o.rmempty = true;
		o.validate = function(section_id, value) {
			if (!value || value === '')
				return true;
			if (!/^[0-9a-fA-F]{32}$/.test(value.trim()))
				return _('Secret must be empty or exactly 32 hexadecimal characters.');
			return true;
		};

		o = s.taboption('general', form.Button, '_generate_secret', _('Generate Secret'));
		o.inputtitle = _('Generate Secret');
		o.inputstyle = 'action';
		o.onclick = function(ev, section_id) {
			var newSecret = generateHex32();
			var secretOpt = this.section.getOption('secret');
			var uiElem = secretOpt ? secretOpt.getUIElement(section_id) : null;
			if (uiElem) {
				uiElem.setValue(newSecret);
				var input = uiElem.node ? uiElem.node.querySelector('input') : null;
				if (input)
					input.dispatchEvent(new Event('change', { bubbles: true }));
			}
			ui.addNotification(null, E('p', _('Generated new 32-char hex secret. Click Save & Apply to persist.')), 'info');
		};

		o = s.taboption('general', form.Value, 'fake_tls_domain', _('Fake TLS Domain'),
			_('Optional SNI domain for Fake TLS (ee-secret) masking. Leave empty for standard dd-secret mode.'));
		o.placeholder = 'example.com';
		o.rmempty = true;

		o = s.taboption('general', form.DynamicList, 'dc_ip', _('Target DC IPs'),
			_('Mappings in DC:IPv4 format (e.g. 2:149.154.167.220). Empty list passes --no-dc-ip.'));
		o.placeholder = '2:149.154.167.220';
		o.validate = function(section_id, value) {
			if (!value || value === '')
				return true;
			if (!/^\d+:\d{1,3}(\.\d{1,3}){3}$/.test(value.trim()))
				return _('Must be in DC:IPv4 format, e.g. 2:149.154.167.220.');
			return true;
		};

		/* Advanced Tab */
		o = s.taboption('advanced', form.Value, 'pool_size', _('WS Connection Pool Size'),
			_('Number of pooled WebSocket connections per DC (default 2 for 256 MB RAM routers; 0 disables pooling).'));
		o.datatype = 'uinteger';
		o.placeholder = '2';
		o.default = '2';
		o.rmempty = false;

		o = s.taboption('advanced', form.Value, 'buf_kb', _('Buffer Size (KB)'),
			_('0 = Linux kernel TCP auto-tuning (recommended). Non-zero sets SO_RCVBUF/SO_SNDBUF in KB (min 4).'));
		o.datatype = 'uinteger';
		o.placeholder = '0';
		o.default = '0';
		o.rmempty = false;
		o.validate = function(section_id, value) {
			if (value === '' || value === null)
				return true;
			var n = Number(value);
			if (isNaN(n) || n < 0 || (n > 0 && n < 4))
				return _('Must be 0 (kernel auto-tuning) or >= 4 KB.');
			return true;
		};

		o = s.taboption('advanced', form.Flag, 'cfproxy', _('Enable CF Proxy Fallback'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('advanced', form.DynamicList, 'cfproxy_domain', _('CF Proxy Domains'),
			_('User Cloudflare-proxied domain(s) for WebSocket fallback.'));
		o.placeholder = 'ws.example.com';

		o = s.taboption('advanced', form.DynamicList, 'cfproxy_worker_domain', _('CF Worker Domains'),
			_('Cloudflare Worker domain(s) for WebSocket fallback.'));
		o.placeholder = 'tg-ws.example.workers.dev';

		o = s.taboption('advanced', form.Flag, 'no_secure', _('No Secure (--no-secure)'),
			_('Use plain HTTP port 80 for Cloudflare proxy and worker connections.'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('advanced', form.Flag, 'proxy_protocol', _('PROXY Protocol v1'),
			_('Accept HAProxy PROXY protocol v1 header from upstream reverse proxies.'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('advanced', form.Flag, 'force_test_dc', _('Force Test DC'),
			_('Route all client traffic to Telegram TEST datacenters.'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('advanced', form.Flag, 'insecure', _('Skip TLS Verification (--insecure)'),
			_('Disable upstream TLS certificate verification (use with caution).'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('advanced', form.Flag, 'verbose', _('Verbose Logs'));
		o.default = '0';
		o.rmempty = false;

		/* DPI Bypass Tab */
		o = s.taboption('dpi', form.ListValue, 'dpi_mode', _('DPI Bypass Mode'));
		o.value('tlsrec+split', _('TLS Record Split + TCP Split (Recommended)'));
		o.value('tlsrec', _('TLS Record Split only'));
		o.value('split', _('TCP Split only'));
		o.value('off', _('Disabled'));
		o.default = 'tlsrec+split';
		o.rmempty = false;

		o = s.taboption('dpi', form.Value, 'dpi_split_delay_ms', _('Split Delay (ms)'),
			_('Delay in milliseconds between split TLS/TCP handshake segments.'));
		o.datatype = 'uinteger';
		o.placeholder = '2';
		o.default = '2';
		o.rmempty = false;

		o = s.taboption('dpi', form.Value, 'dpi_mss', _('TCP MSS Clamp (TCP_MAXSEG)'),
			_('0 = default; try 88, 128, or 536 if ISP throttles handshake.'));
		o.datatype = 'uinteger';
		o.placeholder = '0';
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('dpi', form.Flag, 'dpi_http_split', _('HTTP Upgrade Request Split'),
			_('Split the HTTP WebSocket Upgrade request across writes to evade HTTP DPI inspection.'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('dpi', form.Flag, 'dpi_http_mix_case', _('HTTP Header Mixed Case'),
			_('Use mixed-case HTTP headers on WebSocket Upgrade requests.'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('dpi', form.Flag, 'prefer_fronting', _('Prefer Domain Fronting'),
			_('Try configured Fronting SNI domains before direct Telegram TLS SNI.'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('dpi', form.DynamicList, 'fronting_sni', _('Fronting SNI Domains'),
			_('SNI hostnames used for Cloudflare domain fronting (e.g. sprinthost.ru, vk.com).'));
		o.placeholder = 'sprinthost.ru';

		o = s.taboption('dpi', form.Value, 'stall_timeout', _('Stall Timeout (seconds)'),
			_('Seconds before aborting 16KB-stalled upstream and rotating route; 0 disables.'));
		o.datatype = 'uinteger';
		o.placeholder = '12';
		o.default = '12';
		o.rmempty = false;

		/* Logs Tab */
		o = s.taboption('logs', form.DummyValue, '_logs');
		o.renderWidget = function() {
			var logArea = E('textarea', {
				'readonly': 'readonly',
				'wrap': 'off',
				'rows': 22,
				'style': 'width:100%;font-family:monospace;font-size:12px;resize:vertical;'
			}, _('Loading logs...'));

			function fetchLogs() {
				return fs.exec('/sbin/logread', ['-e', 'tg-ws-proxy']).then(function(res) {
					var text = (res && res.stdout) ? res.stdout.trim() : '';
					logArea.value = text || _('No tg-ws-proxy log entries found.');
					logArea.scrollTop = logArea.scrollHeight;
				}).catch(function(err) {
					logArea.value = _('Failed to read logs: %s').format(err.message || err);
				});
			}

			var refreshBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
				'style': 'margin-bottom:8px;',
				'click': function() {
					fetchLogs();
				}
			}, _('Refresh Logs'));

			fetchLogs();

			return E('div', {}, [
				E('div', {}, [ refreshBtn ]),
				logArea
			]);
		};

		return m.render().then(function(mapEl) {
			return E('div', {}, [
				statusBox,
				mapEl
			]);
		});
	}
});
