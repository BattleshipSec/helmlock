// Team server pages (V1 B5): your connected computers, and (owners and
// admins) the organization's access log. All text is rendered as text.

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Laptop } from "lucide-react";

import { EmptyState } from "@/components/EmptyState";
import { Loading, QueryError } from "@/components/QueryState";
import { Button } from "@/components/ui/button";
import { PageBody, PageHeader } from "@/components/ui/PageHeader";
import { Table, Td, Th } from "@/components/ui/Table";
import { fetchAccessLog, fetchDevices, revokeDevice } from "@/lib/api";
import { formatDateTime } from "@/lib/format";

export function DevicesPage() {
  const client = useQueryClient();
  const q = useQuery({ queryKey: ["team-devices"], queryFn: fetchDevices });
  if (q.isPending) return <Loading label="Loading your computers…" />;
  if (q.isError) return <QueryError error={q.error} what="your computers" />;
  return (
    <PageBody>
      <PageHeader
        title="Your computers"
        description={
          <>
            Computers connected with <code className="font-mono">helmlock login</code>. Revoking one stops it from
            syncing immediately.
          </>
        }
      />
      {q.data.length === 0 ? (
        <EmptyState icon={<Laptop />} title="No computers connected yet">
          Run <code className="font-mono">helmlock login</code> on a computer to connect it.
        </EmptyState>
      ) : (
        <Table label="Connected computers">
          <thead>
            <tr>
              <Th>Name</Th>
              <Th>Organization</Th>
              <Th>Connected</Th>
              <Th>Last sync</Th>
              <Th>
                <span className="sr-only">Actions</span>
              </Th>
            </tr>
          </thead>
          <tbody>
            {q.data.map((d) => (
              <tr key={d.id}>
                <Td className="font-medium">{d.name}</Td>
                <Td className="text-muted-foreground">{d.org_id}</Td>
                <Td className="whitespace-nowrap text-muted-foreground tabular-nums">{formatDateTime(d.created_at)}</Td>
                <Td className="whitespace-nowrap text-muted-foreground tabular-nums">
                  {d.last_seen_at ? formatDateTime(d.last_seen_at) : "never"}
                </Td>
                <Td className="py-2 text-right">
                  {d.revoked_at ? (
                    <span className="text-muted-foreground">revoked</span>
                  ) : (
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() =>
                        void revokeDevice(d.id).then(() => client.invalidateQueries({ queryKey: ["team-devices"] }))
                      }
                    >
                      Revoke
                    </Button>
                  )}
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </PageBody>
  );
}

export function AccessLogPage() {
  const q = useQuery({ queryKey: ["team-access-log"], queryFn: fetchAccessLog });
  if (q.isPending) return <Loading label="Loading the access log…" />;
  if (q.isError) return <QueryError error={q.error} what="the access log" />;
  return (
    // A focusable region, so keyboard users can scroll it.
    <PageBody width="wide" region="Access log">
      <PageHeader
        title="Access log"
        description="Who viewed or exported what in this organization, newest first. Entries can't be edited or deleted."
      />
      <Table label="Access log">
        <thead>
          <tr>
            <Th>When</Th>
            <Th>User</Th>
            <Th>Action</Th>
            <Th>What</Th>
          </tr>
        </thead>
        <tbody>
          {q.data.map((e, i) => (
            <tr key={`${e.ts}-${i}`}>
              <Td className="py-2 text-muted-foreground tabular-nums sm:whitespace-nowrap">{formatDateTime(e.ts)}</Td>
              <Td className="py-2 font-mono text-xs break-all">{e.user_id}</Td>
              <Td className="py-2">{e.action}</Td>
              <Td className="py-2 font-mono text-xs break-all">{e.target}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </PageBody>
  );
}
