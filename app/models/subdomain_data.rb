class SubdomainData
  include Mongoid::Document
  include Mongoid::Timestamps

  field :scan_id, type: BSON::ObjectId
  field :subdomains, type: Array, default: []

  belongs_to :virus_total, foreign_key: :scan_id, class_name: 'VirusTotal'
end
