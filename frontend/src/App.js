import React, { useState, useEffect } from 'react';

const API = process.env.REACT_APP_API_URL || 'http://localhost:8000';

/* ── helpers ─────────────────────────────────────────────── */
const cls = (...a) => a.filter(Boolean).join(' ');
const fmt = (n, cur = 'BOB') =>
  new Intl.NumberFormat('es-BO', { style: 'currency', currency: cur }).format(n);
const statusColor = (s) =>
  ({ APPROVED: '#16a34a', DECLINED: '#dc2626', REFUNDED: '#7c3aed', PENDING: '#ca8a04' }[s] || '#6b7280');

const BADGE = {
  APPROVED: { bg: '#dcfce7', color: '#15803d', label: '✓ Aprobado' },
  DECLINED: { bg: '#fee2e2', color: '#b91c1c', label: '✗ Rechazado' },
  REFUNDED: { bg: '#ede9fe', color: '#6d28d9', label: '↩ Devuelto' },
  PENDING:  { bg: '#fef9c3', color: '#a16207', label: '⏳ Pendiente' },
};

/* ── subcomponents ───────────────────────────────────────── */
function Badge({ status }) {
  const b = BADGE[status] || {};
  return (
    <span style={{ background: b.bg, color: b.color, padding: '2px 10px', borderRadius: 12,
      fontSize: 12, fontWeight: 700, letterSpacing: 0.3 }}>
      {b.label || status}
    </span>
  );
}

function Card({ children, style }) {
  return (
    <div style={{ background: '#fff', borderRadius: 12, boxShadow: '0 1px 6px rgba(0,0,0,.08)',
      padding: 24, ...style }}>
      {children}
    </div>
  );
}

function Input({ label, ...props }) {
  return (
    <label style={{ display: 'block', marginBottom: 14 }}>
      <span style={{ fontSize: 13, fontWeight: 600, color: '#374151', display: 'block', marginBottom: 4 }}>
        {label}
      </span>
      <input
        style={{ width: '100%', padding: '9px 12px', border: '1px solid #d1d5db', borderRadius: 8,
          fontSize: 14, outline: 'none', boxSizing: 'border-box' }}
        {...props}
      />
    </label>
  );
}

function Spinner() {
  return <span style={{ display: 'inline-block', width: 16, height: 16, border: '2px solid #fff',
    borderTopColor: 'transparent', borderRadius: '50%', animation: 'spin .6s linear infinite' }} />;
}

/* ── payment form ────────────────────────────────────────── */
function PaymentForm({ onResult }) {
  const [form, setForm] = useState({
    merchantId: 'merchant-001', amount: '150', currency: 'BOB',
    description: 'Compra en tienda online', cardLast4: '1234', cardholder: 'Juan Pérez',
  });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const set = (k) => (e) => setForm(f => ({ ...f, [k]: e.target.value }));

  const submit = async (e) => {
    e.preventDefault();
    setLoading(true); setError('');
    try {
      const res = await fetch(`${API}/v1/payments`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...form, amount: parseFloat(form.amount) }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Error en el pago');
      onResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <form onSubmit={submit}>
      <Input label="Comercio" value={form.merchantId} onChange={set('merchantId')} required />
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <Input label="Monto" type="number" min="0.01" step="0.01" value={form.amount} onChange={set('amount')} required />
        <Input label="Moneda" value={form.currency} onChange={set('currency')} required />
      </div>
      <Input label="Descripción" value={form.description} onChange={set('description')} required />
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <Input label="Últimos 4 dígitos" maxLength={4} minLength={4} value={form.cardLast4} onChange={set('cardLast4')} required />
        <Input label="Titular" value={form.cardholder} onChange={set('cardholder')} required />
      </div>
      <div style={{ background: '#f0f9ff', border: '1px solid #bae6fd', borderRadius: 8, padding: '10px 14px',
        fontSize: 12, color: '#0369a1', marginBottom: 16 }}>
        💡 <strong>Demo:</strong> tarjeta <code>0000</code> → siempre rechaza · monto &gt; 1000 → rechazado por riesgo
      </div>
      {error && <div style={{ color: '#dc2626', marginBottom: 10, fontSize: 13 }}>⚠ {error}</div>}
      <button type="submit" disabled={loading}
        style={{ width: '100%', padding: '11px 0', borderRadius: 8, border: 'none', cursor: 'pointer',
          background: loading ? '#93c5fd' : '#2563eb', color: '#fff', fontWeight: 700, fontSize: 15,
          display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8 }}>
        {loading ? <><Spinner /> Procesando…</> : '💳 Procesar pago'}
      </button>
    </form>
  );
}

/* ── result card ─────────────────────────────────────────── */
function ResultCard({ txn, onRefund }) {
  const [loading, setLoading] = useState(false);
  const [current, setCurrent] = useState(txn);

  const refund = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API}/v1/payments/${current.transactionId}/refund`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Cliente solicita devolución' }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail);
      setCurrent(data);
      onRefund(data);
    } catch (err) {
      alert(err.message);
    } finally {
      setLoading(false);
    }
  };

  const rows = [
    ['ID transacción', current.transactionId],
    ['Monto', fmt(current.amount, current.currency)],
    ['Comercio', current.merchantId],
    ['Descripción', current.description],
    ['Token PAN', <code style={{ fontSize: 11 }}>{current.token}</code>],
    ['Hash ledger', <code style={{ fontSize: 10, wordBreak: 'break-all' }}>{current.ledgerHash}</code>],
    ['Fecha', new Date(current.timestamp).toLocaleString('es-BO')],
  ];

  return (
    <div style={{ border: `2px solid ${statusColor(current.status)}`, borderRadius: 12, padding: 20, marginTop: 20 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <h3 style={{ margin: 0, color: '#111827' }}>Resultado del pago</h3>
        <Badge status={current.status} />
      </div>
      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
        <tbody>
          {rows.map(([k, v]) => (
            <tr key={k}>
              <td style={{ padding: '5px 0', color: '#6b7280', fontWeight: 600, whiteSpace: 'nowrap', paddingRight: 16 }}>{k}</td>
              <td style={{ padding: '5px 0', color: '#111827' }}>{v}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {current.status === 'APPROVED' && (
        <button onClick={refund} disabled={loading}
          style={{ marginTop: 16, padding: '8px 20px', borderRadius: 8, border: '1px solid #7c3aed',
            background: '#ede9fe', color: '#6d28d9', fontWeight: 600, cursor: 'pointer', fontSize: 13,
            display: 'flex', alignItems: 'center', gap: 6 }}>
          {loading ? <><Spinner style={{ borderColor: '#6d28d9' }} /> Procesando…</> : '↩ Devolver pago'}
        </button>
      )}
    </div>
  );
}

/* ── ledger list ─────────────────────────────────────────── */
function Ledger({ refresh }) {
  const [txns, setTxns] = useState([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setLoading(true);
    fetch(`${API}/v1/payments`)
      .then(r => r.json())
      .then(d => setTxns(d.transactions || []))
      .finally(() => setLoading(false));
  }, [refresh]);

  if (loading) return <p style={{ color: '#6b7280', textAlign: 'center' }}>Cargando transacciones…</p>;
  if (!txns.length) return <p style={{ color: '#9ca3af', textAlign: 'center', fontSize: 13 }}>Sin transacciones aún.</p>;

  return (
    <div style={{ overflowX: 'auto' }}>
      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
        <thead>
          <tr style={{ background: '#f9fafb', borderBottom: '2px solid #e5e7eb' }}>
            {['ID', 'Comercio', 'Monto', 'Estado', 'Fecha'].map(h => (
              <th key={h} style={{ padding: '8px 10px', textAlign: 'left', color: '#374151', fontWeight: 700 }}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {txns.map((t, i) => (
            <tr key={t.transactionId} style={{ background: i % 2 ? '#f9fafb' : '#fff', borderBottom: '1px solid #f3f4f6' }}>
              <td style={{ padding: '7px 10px', fontFamily: 'monospace', fontSize: 11 }}>{t.transactionId}</td>
              <td style={{ padding: '7px 10px' }}>{t.merchantId}</td>
              <td style={{ padding: '7px 10px', fontWeight: 600 }}>{fmt(t.amount, t.currency)}</td>
              <td style={{ padding: '7px 10px' }}><Badge status={t.status} /></td>
              <td style={{ padding: '7px 10px', color: '#6b7280' }}>{new Date(t.timestamp).toLocaleString('es-BO')}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ── App ─────────────────────────────────────────────────── */
export default function App() {
  const [lastResult, setLastResult] = useState(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [tab, setTab] = useState('pay');

  const handleResult = (data) => {
    setLastResult(data);
    setRefreshTick(t => t + 1);
    setTab('pay');
  };

  return (
    <>
      <style>{`
        * { box-sizing: border-box; }
        body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
          background: #f3f4f6; min-height: 100vh; }
        @keyframes spin { to { transform: rotate(360deg); } }
        code { background: #f3f4f6; padding: 2px 5px; border-radius: 4px; }
      `}</style>

      {/* Header */}
      <header style={{ background: '#1e40af', color: '#fff', padding: '16px 24px',
        display: 'flex', alignItems: 'center', gap: 12 }}>
        <span style={{ fontSize: 28 }}>💳</span>
        <div>
          <h1 style={{ margin: 0, fontSize: 22, fontWeight: 800 }}>BisaPay</h1>
          <p style={{ margin: 0, fontSize: 12, opacity: 0.75 }}>Pasarela de Pagos · POC Demo</p>
        </div>
        <div style={{ marginLeft: 'auto', background: '#3b82f6', borderRadius: 20, padding: '4px 14px',
          fontSize: 11, fontWeight: 600 }}>
          API: {API}
        </div>
      </header>

      {/* Tabs */}
      <div style={{ display: 'flex', borderBottom: '2px solid #e5e7eb', background: '#fff', paddingLeft: 24 }}>
        {[['pay', '💳 Nuevo pago'], ['ledger', '📋 Movimientos']].map(([id, label]) => (
          <button key={id} onClick={() => setTab(id)}
            style={{ padding: '12px 20px', border: 'none', background: 'none', cursor: 'pointer',
              fontWeight: tab === id ? 700 : 400, color: tab === id ? '#2563eb' : '#6b7280',
              borderBottom: tab === id ? '2px solid #2563eb' : '2px solid transparent',
              marginBottom: -2, fontSize: 14 }}>
            {label}
          </button>
        ))}
      </div>

      {/* Content */}
      <main style={{ maxWidth: 760, margin: '32px auto', padding: '0 16px' }}>
        {tab === 'pay' && (
          <>
            <Card>
              <h2 style={{ margin: '0 0 20px', color: '#1e40af' }}>Procesar pago</h2>
              <PaymentForm onResult={handleResult} />
            </Card>
            {lastResult && (
              <ResultCard txn={lastResult} onRefund={(d) => { setLastResult(d); setRefreshTick(t => t + 1); }} />
            )}
          </>
        )}
        {tab === 'ledger' && (
          <Card>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
              <h2 style={{ margin: 0, color: '#1e40af' }}>Registro de movimientos</h2>
              <button onClick={() => setRefreshTick(t => t + 1)}
                style={{ padding: '7px 16px', borderRadius: 8, border: '1px solid #d1d5db',
                  background: '#fff', cursor: 'pointer', fontSize: 13, color: '#374151' }}>
                🔄 Actualizar
              </button>
            </div>
            <Ledger refresh={refreshTick} />
          </Card>
        )}
      </main>
    </>
  );
}
