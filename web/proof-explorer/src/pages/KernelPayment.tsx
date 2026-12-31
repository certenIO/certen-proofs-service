// Kernel Payment Page - what the service says of a kernel payment, with the evidence to check it elsewhere
import React, { useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import { Alert, Breadcrumb, Button, Card, Descriptions, Input, Space, Spin, Typography } from 'antd';
import { RiDownloadLine, RiHomeLine } from 'react-icons/ri';

import { useAsync } from '../hooks';
import proofApi from '../api/proofApi';
import { KernelLeg, KernelLevel, KernelPayment as Payment, chainName, checkCommand, effectsOf, fileName, levelOf, outcomeOf, paymentHash, stateOf, verifierVersion } from '../kernel';

const { Title, Text, Paragraph } = Typography;

interface LegProps {
  hash: string;
  leg: KernelLeg;
  level?: KernelLevel;
  onDownload: (leg: number) => void;
}

const Hash = ({ value }: { value?: string }) => (value ? <Text code style={{ wordBreak: 'break-all' }}>{value}</Text> : <Text type="secondary">none</Text>);

export function LegCard({ hash, leg, level, onDownload }: LegProps) {
  return (
    <Card style={{ marginBottom: 16 }} title={`Leg ${leg.leg_index}: ${chainName(leg.chain_id)}`}>
      <Descriptions column={1} size="small" bordered>
        <Descriptions.Item label="How far it is">{stateOf(leg)}</Descriptions.Item>
        <Descriptions.Item label="Outcome">{outcomeOf(leg)}</Descriptions.Item>
        <Descriptions.Item label="Finality">{levelOf(leg, level)}</Descriptions.Item>
        <Descriptions.Item label="Declared effects">{effectsOf(leg)}</Descriptions.Item>
        <Descriptions.Item label="Transaction on the chain"><Hash value={leg.evm_tx} /></Descriptions.Item>
        <Descriptions.Item label="Entry on Accumulate"><Hash value={leg.write_back_tx} /></Descriptions.Item>
        {level && <Descriptions.Item label="SHA-256 of the evidence file"><Hash value={level.file_sha256} /></Descriptions.Item>}
      </Descriptions>
      {!!leg.corrections?.length && (
        <Alert style={{ marginTop: 12 }} type="warning" message="The service has found something out about this leg after its evidence was finished. The lines above say what holds now." />
      )}
      {leg.proven && (
        <div style={{ marginTop: 16 }}>
          <Button icon={<RiDownloadLine />} onClick={() => onDownload(leg.leg_index)}>Download the evidence file</Button>
          <Paragraph style={{ marginTop: 12 }}>
            Check it on your own computer, with Node.js. After the program is installed it needs no network and does not ask CERTEN:
          </Paragraph>
          <pre>{checkCommand(hash, leg.leg_index)}</pre>
          <Paragraph>
            This needs version {verifierVersion} or newer of @certen.io/proof-verify. One before 0.9.1 refuses every payment whose outcome was decided on 1 January 2027 at
            18:00 UTC or later, with the reason release_unknown, and one before 0.7.0 does not have the program certen-verify: neither says anything about the payment. If npm answers that there is no version {verifierVersion}, it is not published yet. Keep
            the file, it can be checked later just as well.
          </Paragraph>
          <Text type="secondary">
            It ends with 0 when the evidence is verified, with 1 when it is refused, and with another number when it could not establish everything. It prints the
            transaction, the outcome and the finality level that the file shows. Compare them with the payment that you mean.
          </Text>
        </div>
      )}
    </Card>
  );
}

interface ViewProps {
  hash: string;
  payment: Payment;
  levels: Record<number, KernelLevel | undefined>;
  onDownload: (leg: number) => void;
}

export function KernelPaymentView({ hash, payment, levels, onDownload }: ViewProps) {
  const legs = payment.kernel_legs ?? [];
  return (
    <>
      <Alert
        style={{ marginBottom: 16 }}
        type="info"
        message="This page proves nothing."
        description="It shows what the CERTEN proofs service says. The evidence file is what you can check yourself, without this page and without CERTEN."
      />
      {legs.length === 0 && <Alert type="warning" message="The service names no legs of this payment." />}
      {legs.map((leg) => (
        <LegCard key={leg.leg_index} hash={hash} leg={leg} level={levels[leg.leg_index]} onDownload={onDownload} />
      ))}
    </>
  );
}

async function load(hash: string) {
  const payment = await proofApi.getKernelPayment(hash);
  const levels: Record<number, KernelLevel | undefined> = {};
  await Promise.all(
    (payment.kernel_legs ?? []).filter((l) => l.proven).map(async (l) => {
      // a level that cannot be read is shown as not told, and takes nothing else away
      levels[l.leg_index] = await proofApi.getKernelLevel(hash, l.leg_index).catch(() => undefined);
    })
  );
  return { payment, levels };
}

function Found({ hash }: { hash: string }) {
  const [token, setToken] = useState('');
  const [problem, setProblem] = useState('');
  const found = useAsync(() => load(hash), [hash]);

  const download = async (leg: number) => {
    setProblem('');
    try {
      const at = URL.createObjectURL(await proofApi.downloadKernelEvidence(hash, leg));
      const a = document.createElement('a');
      a.href = at;
      a.download = fileName(hash, leg);
      a.click();
      setTimeout(() => URL.revokeObjectURL(at), 60000);
    } catch (e) {
      setProblem((e as Error).message);
    }
  };

  return (
    <>
      <Card style={{ marginBottom: 16 }}>
        <Title level={4} style={{ margin: 0 }}>Kernel payment</Title>
        <Text type="secondary">Accumulate transaction: </Text>
        <Hash value={hash} />
        <Space.Compact style={{ width: '100%', marginTop: 12 }}>
          <Input.Password
            placeholder="Access token, if the service asks for one. It is kept until this page is closed."
            autoComplete="off"
            value={token}
            onChange={(e) => setToken(e.target.value)}
          />
          <Button onClick={() => { proofApi.setAccessToken(token.trim()); found.reload(); }}>Ask again</Button>
        </Space.Compact>
      </Card>
      {problem && <Alert style={{ marginBottom: 16 }} type="error" message="The evidence file could not be downloaded" description={problem} />}
      {found.loading && <Spin size="large" />}
      {!found.loading && found.error && <Alert type="error" message="This payment cannot be shown" description={found.error.message} />}
      {!found.loading && found.data && <KernelPaymentView hash={hash} {...found.data} onDownload={download} />}
    </>
  );
}

function KernelPayment() {
  const { id } = useParams();
  const hash = paymentHash(id ?? '');
  return (
    <div>
      <Breadcrumb
        style={{ marginBottom: 16 }}
        items={[{ title: <Link to="/"><RiHomeLine /> Home</Link> }, { title: 'Kernel payment' }]}
      />
      {hash ? <Found key={hash} hash={hash} /> : <Alert type="error" message="This is no kernel payment" description="Its name is kernel: and 64 hexadecimal digits, or the transaction hash alone." />}
    </div>
  );
}

export default KernelPayment;
