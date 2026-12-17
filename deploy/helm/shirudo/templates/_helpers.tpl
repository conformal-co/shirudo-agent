{{- define "shirudo.name" -}}shirudo{{- end -}}
{{- /* Cluster-scoped objects carry this name too: it always says shirudo. */ -}}
{{- define "shirudo.fullname" -}}
{{- if contains "shirudo" .Release.Name -}}
{{ .Release.Name | trunc 40 | trimSuffix "-" }}
{{- else -}}
{{ printf "%s-shirudo" (.Release.Name | trunc 32 | trimSuffix "-") }}
{{- end -}}
{{- end -}}
{{- define "shirudo.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end -}}
{{- define "shirudo.labels" -}}
app.kubernetes.io/name: shirudo
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "shirudo.selector" -}}
app.kubernetes.io/name: shirudo
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "shirudo.webhookName" -}}{{ include "shirudo.fullname" . }}-webhook{{- end -}}
{{- define "shirudo.scheduling" -}}
{{- with .Values.tolerations }}
tolerations:
{{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
{{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.priorityClassName }}
priorityClassName: {{ . }}
{{- end }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
{{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}
{{- /* The policy as a dict, with the release namespace excluded. */ -}}
{{- define "shirudo.policyDict" -}}
{{- $p := deepCopy .Values.policy -}}
{{- $_ := set $p "excludeNamespaces" (append ($p.excludeNamespaces | default list) .Release.Namespace | uniq) -}}
{{- toYaml $p -}}
{{- end -}}
{{- define "shirudo.policy" -}}
{{- $p := include "shirudo.policyDict" . | fromYaml -}}
{{- $_ := set $p "hostRoot" "/host" -}}
{{- toJson $p -}}
{{- end -}}
{{- /* webhook.json; a volume mode that cannot work fails the render. */ -}}
{{- define "shirudo.webhookConfig" -}}
{{- $w := .Values.webhook -}}
{{- if not (has $w.volume (list "auto" "csi" "init" "hostPath")) }}{{ fail "webhook.volume: want auto, csi, init or hostPath" }}{{ end -}}
{{- if and (eq $w.volume "hostPath") .Values.openshift.enabled }}{{ fail "webhook.volume=hostPath: OpenShift's restricted SCCs refuse a pod with a hostPath volume; use csi or init" }}{{ end -}}
{{- if and (eq $w.volume "csi") (not .Values.csi.enabled) }}{{ fail "webhook.volume=csi needs csi.enabled" }}{{ end -}}
{{- if and (eq $w.volume "init") (not $w.initImage) }}{{ fail "webhook.volume=init needs webhook.initImage" }}{{ end -}}
{{- if and (eq $w.volume "auto") (not .Values.csi.enabled) (not $w.initImage) }}{{ fail "webhook.volume=auto needs csi.enabled or webhook.initImage (hostPath only with webhook.volume=hostPath)" }}{{ end -}}
{{- $p := include "shirudo.policyDict" . | fromYaml -}}
{{- $_ := set $p "mode" ($w.mode | default "opt-in") -}}
{{- $_ := set $p "volume" $w.volume -}}
{{- if eq $w.volume "hostPath" }}{{ $_ := set $p "defaultPodSecurityLevel" $w.defaultPodSecurityLevel }}{{ end -}}
{{- if .Values.csi.enabled }}{{ $_ := set $p "csiDriver" .Values.csi.driverName }}{{ end -}}
{{- if $w.initImage }}{{ $_ := set $p "initImage" $w.initImage }}{{ $_ := set $p "initLanguages" ($w.initLanguages | default list) }}{{ end -}}
{{- toJson $p -}}
{{- end -}}
