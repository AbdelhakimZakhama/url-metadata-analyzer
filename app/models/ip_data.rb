class IpData
  include Mongoid::Document
  include Mongoid::Timestamps

  field :scan_id, type: BSON::ObjectId
  field :dns_resolutions, type: Array, default: []
  field :reverse_ip_lookups, type: Array, default: []

  belongs_to :virus_total, foreign_key: :scan_id, class_name: 'VirusTotal'
end